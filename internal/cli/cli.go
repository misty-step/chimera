// Package cli implements the chimera command line per DESIGN.md §1: a single
// command table drives parsing and --help; stdout carries data only; errors are
// one lowercase line on stderr (and a chimera.error/v1 object on stdout with
// --json); exit codes are 0 ok, 1 error, 2 usage, 3 pending.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"chimera/pkg/config"
	"chimera/pkg/inlet"
)

// Exit codes. No others are ever returned.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitUsage   = 2
	ExitPending = 3
)

// Invocation is one run of the CLI. Tests construct it directly.
type Invocation struct {
	Args   []string
	Env    config.Env
	Dir    string // working directory; "" means the process cwd
	Stdout io.Writer
	Stderr io.Writer
	// Requested is when the work was asked for, when that was before Run was
	// called (a request that waited its turn in 'chimera serve'). Zero means now.
	Requested time.Time
}

// OSEnv reads the process environment.
func OSEnv() config.Env { return os.Getenv }

// Main runs the CLI for the process. A SIGINT or SIGTERM cancels the running
// command; after cleanup the exit code is 1.
func Main(args []string, env config.Env, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := Run(ctx, Invocation{Args: args, Env: env, Stdout: stdout, Stderr: stderr})
	if ctx.Err() != nil {
		return ExitError
	}
	return code
}

type flagSpec struct {
	Long  string
	Short byte   // 0 when none; only -K, -h, -q exist
	Arg   string // value placeholder; "" for boolean flags
	Multi bool   // may repeat; values join with ","
	Help  string
	// Inline marks a boolean flag documented in its companion's help row
	// instead of its own, to keep a page within 24 lines (JSON lists it).
	Inline bool
}

type command struct {
	Path    []string
	Args    string // positional synopsis
	MinArgs int
	MaxArgs int // -1 means variadic (see lint tenant-leak)
	Summary string
	Detail  []string
	Flags   []flagSpec
	Run     func(*ctx) error
	// Reads marks a command that writes nothing — no file, object, ref, or
	// commit — whatever its flags. Over HTTP such a command also answers GET.
	Reads bool
	// Local marks a command that is not an endpoint of 'chimera serve'.
	Local bool
	// Endpoint is the route a Local command reaches over HTTP through a
	// handler of its own rather than the command router — 'inlet nit' is the
	// Inlet, POST /v1/inlet/nit — advertised in GET /v1 like every route.
	Endpoint *routeJSON
}

func (c *command) name() string { return strings.Join(c.Path, " ") }

var (
	flagJSON    = flagSpec{Long: "json", Help: "emit one JSON object on stdout (JSON lines for a stream)"}
	flagConfig  = flagSpec{Long: "config", Arg: "path", Help: "config file (default ./chimera.yaml, then $XDG_CONFIG_HOME/chimera/chimera.yaml)"}
	flagQuiet   = flagSpec{Long: "quiet", Short: 'q', Help: "suppress everything but data and errors"}
	flagHelp    = flagSpec{Long: "help", Short: 'h', Help: "show help"}
	flagStrict  = flagSpec{Long: "strict", Help: "fail closed on unreadable entries and truncated scans"}
	flagProfile = flagSpec{Long: "profile", Arg: "name", Help: "select runtime profile (HTTP POST: top-level profile)"}
	globals     = []flagSpec{flagConfig, flagProfile, flagQuiet, flagHelp}
)

// commands is the single table that defines every command and its --help.
var commands = []*command{
	{
		Path: []string{"lint", "tenant-leak"}, Reads: true, Args: "[paths…]", MaxArgs: -1,
		Summary: "scan for secrets and tenant values",
		Detail: []string{
			"Scans tracked files (git ls-files), or the given paths, against the built-in",
			"secret rules, every tenant value in the loaded config, and the denylist file.",
			"Terms match case-insensitively at word boundaries; binary files are scanned.",
			"Prints path:line:col rule-id per finding, never the matched value.",
			"Exits 1 on any finding, on an unreadable file, or an unreadable denylist.",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runLintTenantLeak,
	},
	{
		Path: []string{"lint", "observability"}, Reads: true, Args: "[<dir>]", MaxArgs: 1,
		Summary: "audit health, telemetry, and client error capture",
		Detail: []string{
			"When <dir> (default .) has a web, worker, or HTTP service surface, checks:",
			"  health     a /healthz or /api/health route reporting status and release",
			"  telemetry  observability.enabled, or server errors to an env-supplied sink",
			"  client     error, unhandledrejection, securitypolicyviolation listeners",
			"             that forward, same-origin under connect-src 'self'",
			"Prints path:line:col rule-id per finding; --json emits chimera.lint/v1.",
			"Exits 0 not-applicable without a surface or with observability.allow: [\"*\"].",
			"--strict exits 1 on an unreadable directory or file or a truncated scan.",
		},
		Flags: []flagSpec{flagStrict, flagJSON},
		Run:   runLintObservability,
	},
	{
		Path: []string{"ring0", "lock"}, Summary: "hash Ring-0 files into .chimera/ring0.lock",
		Detail: []string{
			"Hashes every file matching ring0.paths (SHA-256) into .chimera/ring0.lock.",
			"Changing the lock requires explicit owner approval (PRODUCT.md, Ring-0).",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runRing0Lock,
	},
	{
		Path: []string{"ring0", "verify"}, Reads: true, Summary: "exit 1 if any Ring-0 file differs from the lock",
		Detail: []string{
			"Compares Ring-0 files against .chimera/ring0.lock: modified, added, and",
			"missing files, and ring0.paths globs that differ from the locked set.",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runRing0Verify,
	},
	{
		Path: []string{"capsule", "pack"}, Args: "<dir>", MinArgs: 1, MaxArgs: 1,
		Summary: "build canonical capsule.json and print the address",
		Detail: []string{
			"Hashes every file under <dir> into capsule.json (keys sorted, no whitespace).",
			"The address is sha256 of those bytes: same members and flags, same address.",
		},
		Flags: []flagSpec{flagIntent, flagCheckpoint, flagRepo, flagBaseSHA, flagTag, flagJSON},
		Run:   runCapsulePack,
	},
	{
		Path: []string{"capsule", "push"}, Args: "<dir>", MinArgs: 1, MaxArgs: 1,
		Summary: "secret gate, write-once upload, readback verify",
		Detail: []string{
			"The secret gate scans every byte first; any finding aborts before a request.",
			"Members upload first and capsule.json last, each with If-None-Match: *,",
			"each followed by a GET and SHA-256 comparison. Prints the address.",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runCapsulePush,
	},
	{
		Path: []string{"capsule", "get"}, Args: "<sha256:hex>", MinArgs: 1, MaxArgs: 1,
		Summary: "download a capsule and verify every member hash",
		Flags:   []flagSpec{flagOut, flagJSON},
		Run:     runCapsuleGet,
	},
	{
		Path: []string{"capsule", "attach"}, Args: "<commit> <sha256:hex>", MinArgs: 2, MaxArgs: 2,
		Summary: "add Chimera-Intent and Chimera-Capsule trailers to a commit",
		Detail: []string{
			"Adds both trailers (git interpret-trailers) to HEAD or an unpushed commit",
			"below it, rewriting the linear chain above. Refuses if the capsule is not",
			"in the store, the commit is pushed, or the chain contains a merge.",
		},
		Flags: []flagSpec{flagIntent, flagJSON},
		Run:   runCapsuleAttach,
	},
	{
		Path: []string{"capsule", "write"}, Args: "<dir>", MinArgs: 1, MaxArgs: 1,
		Summary: "pack then push in one step",
		Detail:  []string{"Allocates a checkpoint when --checkpoint is omitted. Prints the address."},
		Flags:   []flagSpec{flagIntent, flagCheckpoint, flagRepo, flagBaseSHA, flagTag, flagJSON},
		Run:     runCapsuleWrite,
	},
	{
		Path: []string{"capsule", "read"}, Args: "<sha256:hex>", MinArgs: 1, MaxArgs: 1,
		Summary: "same as get",
		Flags:   []flagSpec{flagOut, flagJSON},
		Run:     runCapsuleGet,
	},
	{
		Path: []string{"capsule", "verify"}, Reads: true, Args: "<sha256:hex|dir>", MinArgs: 1, MaxArgs: 1,
		Summary: "check every member hash; write nothing",
		Detail: []string{
			"An address is fetched from the store and every member compared with",
			"capsule.json; a directory is checked against its own capsule.json.",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runCapsuleVerify,
	},
	{
		Path: []string{"capsule", "why"}, Reads: true, Args: "<file[:line]>", MinArgs: 1, MaxArgs: 1,
		Summary: "same as 'chimera why'",
		Flags:   []flagSpec{flagJSON},
		Run:     runWhy,
	},
	{
		Path: []string{"ledger", "index"}, Summary: "add the Git tree's T0 documents and any new capsules",
		Detail: []string{
			"T0 rows follow HEAD (added, replaced, removed); capsules in the store that",
			"are not yet indexed are fetched, verified, and added. Converges on rebuild.",
		},
		Flags: []flagSpec{flagRepo, flagJSON},
		Run:   runLedgerIndex,
	},
	{
		Path: []string{"ledger", "query"}, Reads: true, Args: "<text>", MinArgs: 1, MaxArgs: 1,
		Summary: "search; rank tier, then freshness, then BM25",
		Detail: []string{
			"Every word must match (FTS5). A lower tier never outranks a higher one.",
			"STATE is fresh, or drift=N: commits that touched the path since the anchor.",
		},
		Flags: []flagSpec{flagTier, flagPathFilter, flagSuperseded, flagLimit, flagJSON},
		Run:   runLedgerQuery,
	},
	{
		Path: []string{"ledger", "rebuild"}, Summary: "drop the database and replay Git and the object store",
		Detail: []string{"The Ledger is derived: T0 from the Git tree, everything else from capsules."},
		Flags:  []flagSpec{flagRepo, flagJSON},
		Run:    runLedgerRebuild,
	},
	{
		Path: []string{"ledger", "dump"}, Reads: true, Summary: "print every row in canonical form",
		Detail: []string{"One canonical JSON object per line; equal dumps mean equal ledgers."},
		Flags:  []flagSpec{flagCanonical, flagJSON},
		Run:    runLedgerDump,
	},
	{
		Path: []string{"ledger", "status"}, Reads: true, Summary: "row counts per tier and the dump digest",
		Flags: []flagSpec{flagJSON},
		Run:   runLedgerStatus,
	},
	{
		Path: []string{"ledger", "preflight"}, Reads: true, Args: "[paths…]", MaxArgs: -1,
		Summary: "same as 'chimera preflight'",
		Flags:   []flagSpec{flagRepo, flagPaths, flagFailure, flagJSON},
		Run:     runPreflight,
	},
	{
		Path: []string{"preflight"}, Reads: true, Args: "[paths…]", MaxArgs: -1,
		Summary: "at most 2048 bytes of scent for target paths",
		Detail: []string{
			"Highest-authority, freshest non-superseded entries for the paths, plus any",
			"entry recording the same normalized failure signature. WARN lines name",
			"prior failing capsules and the 'chimera why' command that resolves them.",
			"Same inputs and same ledger give byte-identical output.",
		},
		Flags: []flagSpec{flagRepo, flagPaths, flagFailure, flagJSON},
		Run:   runPreflight,
	},
	{
		Path: []string{"run"}, Summary: "run one lane (a bench of K=1) and record its capsule",
		Detail: []string{
			"Provisions a sandbox at --base, runs the lane's harness then the verifier,",
			"Pushes a capsule. Git history is untouched unless --apply. Exits 1 on a FAIL.",
		},
		Flags: runFlags,
		Run:   runRun,
	},
	{
		Path: []string{"lane"}, Summary: "run one declarative lane and record its capsule",
		Flags: runFlags,
		Run:   runRun,
	},
	{
		Path: []string{"lane", "settle"}, Summary: "record external verdicts for a pending builder capsule",
		Detail: []string{"Settles a lane handoff (exit 3). Exits 1 if any external criterion fails."},
		Flags:  settleFlags,
		Run:    runLaneSettle,
	},
	{
		Path: []string{"bench"}, Summary: "fan out K lanes per cell over frozen fixtures",
		Detail: []string{
			"Cells are the cross product of the matrix's LaneConfig axes per fixture.",
			"Every lane starts from the same base_sha and tree; every capsule is tagged",
			"bench:<id>, cell:<hash>, k:<n> and indexed. Prints one row per cell:",
			"criterion pass rate, all-criteria pass count x/K, wall p50/p90, cost (— when",
			"usage was not reported). --json emits the same rows.",
		},
		Flags: []flagSpec{flagMatrix, flagK, flagHTML, flagRepo, flagJSON},
		Run:   runBench,
	},
	{
		Path: []string{"land", "enqueue"}, Args: "<branch>", MinArgs: 1, MaxArgs: 1,
		Summary: "queue a branch's head to land on the target",
		Detail: []string{
			"Pins the branch's current commit in the forge's landing queue (a ref under",
			"refs/chimera/land/<target>/, created by compare-and-swap). FIFO. Queuing the",
			"same commit twice is a no-op; a newer commit takes a new place at the back.",
		},
		Flags: []flagSpec{flagTarget, flagJSON},
		Run:   runLandEnqueue,
	},
	{
		Path: []string{"land", "status"}, Reads: true, Args: "[branch]", MaxArgs: 1,
		Summary: "the queue, the epoch, and what landed or was evicted",
		Detail: []string{
			"Without a branch: target head, highest epoch, queued changes in order, and",
			"recent outcomes. With a branch: exits 0 once it LANDED, 1 if it was EVICTED",
			"(with the reason), 3 while it is still PENDING in the queue.",
		},
		Flags: []flagSpec{flagTarget, flagRepo, flagJSON},
		Run:   runLandStatus,
	},
	{
		Path: []string{"land", "run"}, Summary: "land queued changes, one at a time",
		Detail: []string{
			"Acquires the next epoch (land/<repo>/epoch-<n>, If-None-Match: *), then for",
			"each queued change: rebase onto the target head, verify the rebased tree in a",
			"lane, and push by compare-and-swap; a stale push starts over from the rebase.",
			"A conflicting or failing change is evicted at once with the reason and the",
			"next one proceeds. Trailers survive: squash writes the union of the sources'.",
			"Exits 1 if any change was evicted or a higher epoch fenced this lander.",
		},
		Flags: []flagSpec{flagTarget, flagVerifier, flagSquash, flagOnce, flagRepo, flagJSON},
		Run:   runLandRun,
	},
	{
		Path: []string{"trail"}, Args: "<base>..<head>", MinArgs: 1, MaxArgs: 1,
		Summary: "review a range by its evidence: risk, unmet intent, missing proof",
		Detail: []string{
			"Walks the commits' Chimera-Intent and Chimera-Capsule trailers, fetches and",
			"verifies every capsule, and reports: risk class R0–R3 (Ring-0 paths are R3),",
			"unmet intent and orphan proof (spec drift), commits without trailers (missing",
			"proof), and every verdict. --html writes the static Trail page; --check prints",
			"the forge check summary and exits 1 on FAIL, 3 on PENDING. No single score.",
		},
		Flags: []flagSpec{flagHTML, flagCheck, flagRepo, flagJSON},
		Run:   runTrail,
	},
	{
		Path: []string{"trail", "search"}, Args: "[text]", MaxArgs: 1, Reads: true,
		Summary: "find runs by what their traces say and where their time went",
		Detail: []string{
			"Searches the Ledger's index of every run's trace: prompts, tool calls,",
			"decisions, artifacts, output, verdicts. Each run carries its wall clock:",
			"queued + boot + execute + verify + collect = total, against its budget.",
			"Slowest first under --slow-over or --anomalous, else newest first.",
			"Reads the index only; 'chimera trail show <capsule>' loads one trace.",
		},
		Flags: []flagSpec{flagQuery, flagSlowOver, flagPhase, flagAnomalous, flagKind, flagRepo, flagTraceLimit, flagJSON},
		Run:   runTrailSearch,
	},
	{
		Path: []string{"trail", "show"}, Args: "<sha256:hex>", MinArgs: 1, MaxArgs: 1, Reads: true,
		Summary: "one run's full trace, fetched and verified from the store",
		Detail: []string{
			"Prints the run's timing and scope, then every trace record in order.",
			"The address may be abbreviated to what 'trail search' printed.",
		},
		Flags: []flagSpec{flagKind, flagJSON},
		Run:   runTrailShow,
	},
	{
		Path: []string{"why"}, Reads: true, Args: "<file[:line]>", MinArgs: 1, MaxArgs: 1,
		Summary: "git blame → trailers → capsule: intent, lane, verdicts",
		Detail: []string{
			"Blames the line (or takes the file's last commit), reads its trailers,",
			"fetches and verifies the capsule, and prints intent, capsule, lane, and the",
			"verdicts covering the file. ANCHOR is HEAD-N plus drift: commits that have",
			"touched the file since. Exits 1 when the commit carries no trailers.",
		},
		Flags: []flagSpec{flagJSON},
		Run:   runWhy,
	},
	{
		Path: []string{"version"}, Summary: "print module version and VCS revision", Reads: true,
		Flags: []flagSpec{flagJSON},
		Run:   runVersion,
	},
	{
		Path: []string{"inlet", "nit"}, Summary: "send one nit through the Inlet, as <chimera-nit> would", Local: true,
		Detail: []string{
			"Routes the nit exactly as POST /v1/inlet/nit does. With an edge token of an",
			"owner in CHIMERA_INLET_TOKEN it is classified: a Folio violation becomes a",
			"task Intent (exit 0); new intent joins the one Folio pull request (exit 3",
			"until the debounce window has passed). Otherwise it is appended to the",
			"triage inbox. A refused nit exits 1; a malformed one exits 2.",
		},
		Flags:    []flagSpec{flagText, flagURL, flagSelector, flagViewportW, flagViewportH, flagDPR, flagJSON},
		Endpoint: &routeJSON{Route: inlet.Path, Methods: []string{"POST"}, Body: inlet.NitSchema},
		Run:      runInletNit,
	},
	{
		Path: []string{"inlet", "inbox"}, Summary: "read the triage inbox, newest first", Reads: true,
		Detail: []string{
			"Lists what was appended for triage: nits from anyone who is not an owner,",
			"and owner nits that could not be routed, with the reason. Bodies are",
			"printed as received and never acted on.",
		},
		Flags: []flagSpec{flagDay, flagInbox, flagRepo, flagJSON},
		Run:   runInletInbox,
	},
}

// ctx is the per-invocation state handed to a command.
type ctx struct {
	context.Context
	cmd    *command
	cfg    *config.Config
	inv    Invocation
	args   []string
	flags  map[string]string // long name → value ("true" for booleans)
	json   bool
	quiet  bool
	colorE bool // ANSI allowed on stderr
	// progressed is set once a progress line has been drawn and not cleared.
	progressed bool
	// started is when the invocation began: the moment work was requested.
	started time.Time
}

// cliError is a failure with an exit code, rendered per DESIGN.md §1.5.
type cliError struct {
	code     int
	object   string // what failed, e.g. a path; may be empty
	msg      string // lowercase description
	next     string // consequence or next action
	findings any
	// noJSON is set when the command already wrote its --json data object
	// (lint observability findings are chimera.lint/v1 data, PRODUCT.md [M2-4]).
	noJSON bool
}

func (e *cliError) Error() string { return e.msg }

func usageErr(object, msg, next string) *cliError {
	return &cliError{code: ExitUsage, object: object, msg: msg, next: next}
}

// Run executes one invocation and returns its exit code.
func Run(parent context.Context, inv Invocation) int {
	if inv.Env == nil {
		inv.Env = func(string) string { return "" }
	}
	if inv.Dir == "" {
		inv.Dir, _ = os.Getwd()
	}
	jsonWanted := false
	for _, a := range inv.Args {
		if a == "--json" {
			jsonWanted = true
		}
	}
	c := &ctx{Context: parent, inv: inv, json: jsonWanted, colorE: colorAllowed(inv.Stderr, inv.Env), started: inv.Requested}
	if c.started.IsZero() {
		c.started = time.Now()
	}

	// Global flags may precede the command words (chimera --json version).
	pre, words, err := splitLeading(inv.Args)
	if err != nil {
		return c.fail("", err)
	}
	cmd, rest, groupPath, err := resolve(words)
	if err != nil {
		return c.fail("", err)
	}
	if cmd == nil {
		// Bare `chimera`, `chimera --help`, or a noun without a verb. Help is
		// data on stdout only when asked for; otherwise this is a usage error
		// rendered like every other error (DESIGN.md §1.5).
		if containsHelp(pre) || containsHelp(rest) {
			if c.json {
				// --help --json: the same table, as data (chimera.help/v1).
				c.emitJSON(helpData(func(cmd *command) bool { return len(groupPath) == 0 || cmd.Path[0] == groupPath[0] }))
				return ExitOK
			}
			text := helpTop()
			if len(groupPath) > 0 {
				text = helpGroup(groupPath)
			}
			io.WriteString(inv.Stdout, text)
			return ExitOK
		}
		if len(groupPath) > 0 {
			return c.fail("", usageErr(groupPath[0], "missing verb", fmt.Sprintf("run 'chimera %s --help'", groupPath[0])))
		}
		return c.fail("", usageErr("", "missing command", "run 'chimera --help'"))
	}
	rest = append(append([]string{}, pre...), rest...)
	c.cmd = cmd
	if err := c.parse(rest); err != nil {
		return c.fail(cmd.name(), err)
	}
	if c.flags["help"] == "true" {
		if c.json {
			c.emitJSON(helpData(func(other *command) bool { return other == cmd }))
			return ExitOK
		}
		io.WriteString(inv.Stdout, helpCommand(cmd))
		return ExitOK
	}
	if name, selected := c.flags["profile"]; selected {
		if name == "" || cmd.name() == "serve" || cmd.name() == "inlet nit" {
			return c.fail(cmd.name(), usageErr("--profile", "requires a name and a command other than serve or inlet nit", "nothing was attempted"))
		}
		if _, err := c.loadConfig(); err != nil {
			return c.fail(cmd.name(), err)
		}
	}
	if err := cmd.Run(c); err != nil {
		return c.fail(cmd.name(), err)
	}
	return ExitOK
}

func containsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// splitLeading separates global flags written before the command words from
// the rest. Only the global flags and --json may appear there; a command's own
// flags are unknown until the command is.
func splitLeading(args []string) (pre, rest []string, err error) {
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "-" || a == "--" || !strings.HasPrefix(a, "-") {
			break
		}
		switch {
		case a == "--json", a == "--help", a == "-h", a == "--quiet", a == "-q", strings.HasPrefix(a, "--config="), strings.HasPrefix(a, "--profile="):
			pre = append(pre, a)
		case a == "--config", a == "--profile":
			if i+1 >= len(args) {
				return nil, nil, usageErr(a, "missing value", "run 'chimera --help'")
			}
			pre = append(pre, a, args[i+1])
			i++
		default:
			return nil, nil, usageErr(a, "unknown flag before the command", "run 'chimera --help'")
		}
	}
	return pre, args[i:], nil
}

// resolve finds the longest command path that prefixes the leading
// non-flag arguments.
func resolve(args []string) (cmd *command, rest []string, group []string, err error) {
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(words) == 2 {
			break
		}
		words = append(words, a)
	}
	for _, c := range commands {
		if len(c.Path) <= len(words) && equal(c.Path, words[:len(c.Path)]) {
			if cmd == nil || len(c.Path) > len(cmd.Path) {
				cmd = c
			}
		}
	}
	if cmd != nil {
		return cmd, args[len(cmd.Path):], nil, nil
	}
	if len(words) == 0 {
		return nil, args, nil, nil
	}
	if isNoun(words[0]) {
		if len(words) == 1 {
			return nil, args[1:], words[:1], nil
		}
		return nil, nil, nil, usageErr(words[0], fmt.Sprintf("unknown verb %q", words[1]), fmt.Sprintf("run 'chimera %s --help'", words[0]))
	}
	return nil, nil, nil, usageErr(words[0], "unknown command", "run 'chimera --help'")
}

func isNoun(w string) bool {
	for _, c := range commands {
		if len(c.Path) == 2 && c.Path[0] == w {
			return true
		}
	}
	return false
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *ctx) parse(args []string) error {
	c.flags = map[string]string{}
	specs := append(append([]flagSpec{}, c.cmd.Flags...), globals...)
	byLong := map[string]flagSpec{}
	byShort := map[byte]flagSpec{}
	for _, f := range specs {
		if f.Long != "k" { // -K is short-only (DESIGN.md §1.1)
			byLong[f.Long] = f
		}
		if f.Short != 0 {
			byShort[f.Short] = f
		}
	}
	next := "run 'chimera " + c.cmd.name() + " --help'"
	positional := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if positional || a == "-" || !strings.HasPrefix(a, "-") {
			c.args = append(c.args, a)
			continue
		}
		if a == "--" {
			positional = true
			continue
		}
		var spec flagSpec
		var value string
		hasValue := false
		switch {
		case strings.HasPrefix(a, "--"):
			name := a[2:]
			if k, v, ok := strings.Cut(name, "="); ok {
				name, value, hasValue = k, v, true
			}
			s, ok := byLong[name]
			if !ok {
				return usageErr("--"+name, "unknown flag", next)
			}
			spec = s
		case len(a) == 2:
			s, ok := byShort[a[1]]
			if !ok {
				return usageErr(a, "unknown flag", next)
			}
			spec = s
		default:
			return usageErr(a, "unknown flag; short flags do not combine", next)
		}
		if spec.Arg == "" {
			if hasValue {
				return usageErr("--"+spec.Long, "takes no value", next)
			}
			c.flags[spec.Long] = "true"
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return usageErr(strings.Fields(flagLabel(spec))[0], "missing value <"+spec.Arg+">", next)
			}
			i++
			value = args[i]
		}
		if prev, ok := c.flags[spec.Long]; ok && spec.Multi {
			value = prev + "," + value
		}
		c.flags[spec.Long] = value
	}
	if c.flags["help"] == "true" {
		return nil
	}
	c.json = c.flags["json"] == "true"
	c.quiet = c.flags["quiet"] == "true"
	if len(c.args) < c.cmd.MinArgs || (c.cmd.MaxArgs >= 0 && len(c.args) > c.cmd.MaxArgs) {
		return usageErr("", fmt.Sprintf("wrong number of arguments (got %d)", len(c.args)), "usage: chimera "+synopsis(c.cmd))
	}
	return nil
}

// loadConfig applies flag > env > file precedence. Load failures are usage errors.
func (c *ctx) loadConfig() (*config.Config, error) {
	if c.cfg != nil {
		return c.cfg, nil
	}
	file := c.flags["config"]
	if file != "" && !isAbs(file) {
		file = join(c.inv.Dir, file)
	}
	cfg, err := config.Load(config.Options{File: file, Dir: c.inv.Dir, Profile: c.flags["profile"]}, c.inv.Env)
	if err != nil {
		var le *config.LoadError
		if errors.As(err, &le) {
			return nil, usageErr("config", lower(le.Msg), "nothing was attempted")
		}
		return nil, usageErr("config", err.Error(), "nothing was attempted")
	}
	c.cfg = cfg
	return cfg, nil
}

// list returns a Multi flag's values, split on commas, without empties.
func (c *ctx) list(name string) []string {
	var out []string
	for _, v := range strings.Split(c.flags[name], ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// abs resolves a user-supplied path against the invocation directory.
func (c *ctx) abs(p string) string {
	if p == "" || isAbs(p) {
		return p
	}
	return join(c.inv.Dir, p)
}

// info writes a progress or summary line to stderr unless -q.
func (c *ctx) info(format string, a ...any) {
	if c.quiet {
		return
	}
	c.clearProgress()
	fmt.Fprintf(c.inv.Stderr, format+"\n", a...)
}

// progress rewrites a single stderr line. It draws only when stderr is a TTY
// that accepts cursor control (DESIGN.md §1.4); otherwise, and under -q, it
// writes nothing at all.
func (c *ctx) progress(format string, a ...any) {
	if c.quiet || !c.colorE {
		return
	}
	fmt.Fprintf(c.inv.Stderr, "\r\x1b[K"+format, a...)
	c.progressed = true
}

// clearProgress erases the progress line before real output follows.
func (c *ctx) clearProgress() {
	if c.progressed {
		io.WriteString(c.inv.Stderr, "\r\x1b[K")
		c.progressed = false
	}
}

// status renders a status word, adding accent color only when allowed.
func (c *ctx) status(word string) string {
	if c.colorE && word != "PASS" {
		return "\x1b[34m" + word + "\x1b[0m"
	}
	return word
}

func (c *ctx) emitJSON(v any) error {
	enc := json.NewEncoder(c.inv.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (c *ctx) fail(command string, err error) int {
	c.clearProgress()
	var ce *cliError
	if !errors.As(err, &ce) {
		ce = &cliError{code: ExitError, msg: lower(err.Error())}
	}
	parts := []string{"chimera"}
	if command != "" {
		parts = append(parts, command)
	}
	if ce.object != "" {
		parts = append(parts, ce.object)
	}
	parts = append(parts, ce.msg)
	line := strings.Join(parts, ": ")
	if ce.next != "" {
		line += "; " + ce.next
	}
	line = strings.ReplaceAll(line, "\n", " ")
	if c.json && !ce.noJSON {
		findings := ce.findings
		if findings == nil {
			findings = []any{}
		}
		_ = c.emitJSON(errorJSON{
			Schema:   "chimera.error/v1",
			Code:     ce.code,
			Command:  command,
			Message:  strings.TrimPrefix(line, "chimera: "),
			Findings: findings,
		})
	}
	fmt.Fprintln(c.inv.Stderr, line)
	return ce.code
}

// errorJSON is the chimera.error/v1 object written to stdout under --json.
type errorJSON struct {
	Schema   string `json:"schema"`
	Code     int    `json:"code"`
	Command  string `json:"command"`
	Message  string `json:"message"`
	Findings any    `json:"findings"`
}

// lower lowercases the first letter of a message, unless the first word is
// an all-caps token such as an HTTP method ("GET cas/…"), which stays as is.
func lower(s string) string {
	if s == "" {
		return s
	}
	word, _, _ := strings.Cut(s, " ")
	if len(word) > 1 && strings.ToUpper(word) == word && strings.ToLower(word) != word {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
