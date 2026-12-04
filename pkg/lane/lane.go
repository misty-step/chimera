package lane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"text/template"
	"time"

	"chimera/pkg/capsule"
)

// Command is a command template with a time bound.
type Command struct {
	Argv    []string
	Timeout time.Duration
}

// Default time bounds when config gives none.
const (
	DefaultHarnessTimeout  = 30 * time.Minute
	DefaultVerifierTimeout = 10 * time.Minute
)

// Price is a model's cost per million tokens.
type Price struct {
	InputPerMTok, OutputPerMTok float64
}

// Spec is everything one lane needs.
type Spec struct {
	Intent  string
	Repo    string // name recorded in the Capsule
	RepoDir string // Git work tree the Runner provisions from
	// Remote, when set, replaces RepoDir: the Runner (a Cloner) fetches
	// BaseSHA from it, so no local checkout is needed.
	Remote   *Remote
	BaseSHA  string
	Lane     capsule.LaneConfig
	Brief    string // task brief; with Lane.Prompt it forms the prompt file
	Harness  Command
	Verifier Command

	AgentVerifier  *capsule.LaneConfig
	Retry          bool
	requireCleanup bool // an external handoff requires clean teardown of every attempt
	// VerifyOnly skips the harness: the lane judges the tree at BaseSHA as it
	// is. Land uses it to verify the tree that will land (PRODUCT.md §2.5).
	VerifyOnly bool
	Tags       []string
	Scent      string            // pre-flight text pushed to the harness (context_policy push)
	Env        []string          // extra KEY=VALUE for harness and verifier
	Ring0      func(string) bool // reports Ring-0 paths; nil means none
	// ProofGate returns the secret-gate rule IDs a proof file trips; a file
	// that trips any is not kept. nil leaves screening to the push gate.
	ProofGate func(path string, data []byte) []string
	Price     *Price           // nil when the model has no configured price
	Now       func() time.Time // nil means time.Now
	// QueuedAt is when the work was requested; the wait until the lane begins
	// is its queued phase. Zero means it did not wait.
	QueuedAt time.Time
	Budget   Budget // wall time the lane's scope allows; zero means the defaults
}

// Budget is the wall time a lane may take before it is an anomaly: Base
// before any change, plus PerLine for every line its diff adds or deletes
// (PRODUCT.md §2.7).
type Budget struct {
	Base, PerLine time.Duration
}

// Default budget when config gives none.
const (
	DefaultBudgetBase    = 5 * time.Minute
	DefaultBudgetPerLine = 6 * time.Second
)

func (b Budget) ms() (base, perLine int64) {
	if b.Base <= 0 {
		b.Base = DefaultBudgetBase
	}
	if b.PerLine <= 0 {
		b.PerLine = DefaultBudgetPerLine
	}
	return b.Base.Milliseconds(), b.PerLine.Milliseconds()
}

// Event is one line of transcript.jsonl: one trace record. Every event names
// the checkpoint, never a commit, so the Capsule can be sealed before any
// commit exists.
//
// start, exec, output, verdict, artifact, phase, and end are what Chimera
// observed. prompt is the prompt Chimera handed the harness (step "lane").
// prompt, tool, decision, artifact, and note with step "harness" or
// "verifier" are what that command reported in $CHIMERA_OUT/trace.jsonl:
// claims, recorded as given.
type Event struct {
	Seq        int      `json:"seq"`
	Checkpoint string   `json:"checkpoint"`
	Event      string   `json:"event"` // start | exec | output | verdict | prompt | tool | decision | artifact | note | phase | end
	Step       string   `json:"step,omitempty"`
	Name       string   `json:"name,omitempty"`   // tool name; phase name
	Body       string   `json:"text,omitempty"`   // prompt, decision, note; an artifact's caption
	Input      string   `json:"input,omitempty"`  // tool input
	Output     string   `json:"output,omitempty"` // tool output
	Path       string   `json:"path,omitempty"`   // artifact
	SHA256     string   `json:"sha256,omitempty"` // artifact Chimera sealed
	Size       *int64   `json:"size,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	Line       string   `json:"line,omitempty"`
	Exit       *int     `json:"exit,omitempty"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	WallMS     *int64   `json:"wall_ms,omitempty"`
	BaseSHA    string   `json:"base_sha,omitempty"`
	Tree       string   `json:"tree,omitempty"`
	ID         string   `json:"id,omitempty"`
	Criterion  string   `json:"criterion,omitempty"`
	Pass       *bool    `json:"pass,omitempty"`
}

// Text renders an event as one transcript line for humans.
func (e Event) Text() string {
	switch e.Event {
	case "start":
		return fmt.Sprintf("start %s base %s tree %s", e.Checkpoint, short(e.BaseSHA), short(e.Tree))
	case "exec":
		s := "$ " + strings.Join(e.Argv, " ")
		if e.Exit != nil {
			s = fmt.Sprintf("%s exit %d", e.Step, *e.Exit)
			if e.TimedOut {
				s = e.Step + " timed out"
			}
			if e.WallMS != nil {
				s += fmt.Sprintf(" · %dms", *e.WallMS)
			}
		}
		return s
	case "output":
		return e.Line
	case "verdict":
		state := "FAIL"
		if e.Pass != nil && *e.Pass {
			state = "PASS"
		}
		return fmt.Sprintf("%s %s %s", e.ID, state, e.Criterion)
	case "end":
		return "end " + e.Checkpoint
	case "prompt", "decision", "note":
		return e.Event + " " + oneLine(e.Body)
	case "tool":
		s := "tool " + e.Name
		if e.Input != "" {
			s += " " + oneLine(e.Input)
		}
		if e.Output != "" {
			s += " → " + oneLine(e.Output)
		}
		if e.Exit != nil {
			s += fmt.Sprintf(" exit %d", *e.Exit)
		}
		if e.WallMS != nil {
			s += fmt.Sprintf(" · %dms", *e.WallMS)
		}
		return s
	case "artifact":
		s := "artifact " + e.Path
		if e.Size != nil {
			s += fmt.Sprintf(" %d bytes", *e.Size)
		}
		if e.Body != "" {
			s += " " + oneLine(e.Body)
		}
		return s
	case "phase":
		if e.WallMS != nil {
			return fmt.Sprintf("phase %s %dms", e.Name, *e.WallMS)
		}
		return "phase " + e.Name
	}
	return e.Event
}

// SearchText is what a trace search matches for this record: every word a
// reader could want to find it by, and nothing that is only bookkeeping.
func (e Event) SearchText() string {
	switch e.Event {
	case "start", "end", "phase":
		return ""
	case "exec":
		if e.Exit != nil {
			return ""
		}
		return strings.Join(e.Argv, " ")
	case "output":
		return e.Line
	case "prompt", "decision", "note":
		return e.Body
	case "tool":
		// The call on one line, what it answered on the next.
		return strings.TrimSpace(strings.TrimSpace(e.Name+" "+e.Input) + "\n" + e.Output)
	case "artifact":
		return strings.TrimSpace(e.Path + " " + e.Body)
	}
	return e.Text()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Result is a finished lane: a packed Capsule directory plus what it holds.
type Result struct {
	Dir        string // packed, ready to push; the caller removes it
	Address    capsule.Address
	Checkpoint string
	BaseSHA    string
	Tree       string
	Verdicts   []capsule.Verdict
	Metrics    capsule.Metrics
	Diff       []byte
	Transcript []Event
	Tags       []string
	// Warning is a problem that did not invalidate the evidence, such as a
	// sandbox that could not be torn down.
	Warning  string
	HeadTree string // set only when external verification is pending
	// Proof lists the members kept from $CHIMERA_OUT/proof, as sealed.
	Proof []capsule.Member
}

// Passed reports whether every criterion passed (and there is at least one).
func (r *Result) Passed() bool {
	for _, v := range r.Verdicts {
		if !v.Pass {
			return false
		}
	}
	return len(r.Verdicts) > 0
}

// maxTranscriptLines bounds output lines recorded per step; the full output
// is kept under proof/.
const maxTranscriptLines = 400

type recorder struct {
	checkpoint string
	events     []Event
	reported   int // records taken from trace files so far
}

func (r *recorder) add(e Event) int {
	e.Seq = len(r.events) + 1
	e.Checkpoint = r.checkpoint
	r.events = append(r.events, e)
	return e.Seq
}

func (r *recorder) output(step string, out []byte) {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return
	}
	skipped := 0
	if len(lines) > maxTranscriptLines {
		skipped = len(lines) - maxTranscriptLines
		lines = lines[skipped:]
	}
	if skipped > 0 {
		r.add(Event{Event: "output", Step: step, Line: fmt.Sprintf("[%d earlier lines in proof/%s.log]", skipped, step)})
	}
	for _, l := range lines {
		r.add(Event{Event: "output", Step: step, Line: strings.ToValidUTF8(l, "�")})
	}
}

func (r *recorder) exec(step string, argv []string, res ExecResult) int {
	r.add(Event{Event: "exec", Step: step, Argv: argv})
	r.output(step, res.Output)
	exit, wall := res.ExitCode, res.WallMS
	return r.add(Event{Event: "exec", Step: step, Exit: &exit, TimedOut: res.TimedOut, WallMS: &wall})
}

// TraceFile is where a harness or verifier may report what it did, one JSON
// object per line, in $CHIMERA_OUT:
//
//	{"kind":"tool","name":"grep","input":"…","output":"…","exit":0,"wall_ms":12}
//	{"kind":"prompt","text":"…"}   {"kind":"decision","text":"…"}
//	{"kind":"artifact","path":"…","text":"…"}   {"kind":"note","text":"…"}
//
// input and output may be strings or any JSON value. The records join the
// transcript in order, attributed to the step that wrote them.
const TraceFile = "trace.jsonl"

const (
	// maxTraceRecords bounds reported records per lane; maxTraceField bounds
	// one field of one record. What is cut is said, never dropped silently.
	maxTraceRecords = 2000
	maxTraceField   = 16 << 10
)

type reported struct {
	Kind   string          `json:"kind"`
	Name   string          `json:"name"`
	Text   string          `json:"text"`
	Input  json.RawMessage `json:"input"`
	Output json.RawMessage `json:"output"`
	Path   string          `json:"path"`
	Exit   *int            `json:"exit"`
	WallMS *int64          `json:"wall_ms"`
}

// field renders a reported value — a JSON string as its text, anything else
// as compact JSON — valid UTF-8 and within the field bound. Compact JSON cut
// at the bound is a JSON prefix, not JSON; the secret gate reads every string
// it still holds as decoded (secretscan.JSONText), at push and in the Ledger.
func field(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		var b bytes.Buffer
		if json.Compact(&b, raw) != nil {
			return ""
		}
		s = b.String()
	}
	return bound(s)
}

func bound(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) > maxTraceField {
		cut := strings.ToValidUTF8(s[:maxTraceField], "")
		return fmt.Sprintf("%s…[%d more bytes]", cut, len(s)-len(cut))
	}
	return s
}

// ingest adds the records of a trace file, attributed to step. seen is what
// an earlier step's read of the same file returned: when the file still
// begins with it, only what follows is new; when it does not, the file was
// rewritten, every record in it is this step's, and that is said. A line
// that is not a record is counted and said, so a malformed report never
// passes as silence.
func (r *recorder) ingest(step string, data, seen []byte) {
	fresh := data
	switch {
	case len(seen) == 0:
	case bytes.HasPrefix(data, seen):
		fresh = data[len(seen):]
	default:
		r.add(Event{Event: "note", Step: "lane", Body: fmt.Sprintf("%s was rewritten by the %s; every record in it is attributed to the %s", TraceFile, step, step)})
	}
	malformed, dropped := 0, 0
	for _, raw := range strings.Split(string(fresh), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if r.reported >= maxTraceRecords {
			dropped++
			continue
		}
		var rep reported
		if json.Unmarshal([]byte(line), &rep) != nil || rep.Kind == "" {
			malformed++ // not JSON, or JSON that is not a record (no kind)
			continue
		}
		e := Event{Step: step, Name: bound(rep.Name), Body: bound(rep.Text), Input: field(rep.Input), Output: field(rep.Output),
			Path: bound(rep.Path), Exit: rep.Exit, WallMS: rep.WallMS}
		switch rep.Kind {
		case "prompt", "tool", "decision", "artifact", "note":
			e.Event = rep.Kind
		default:
			// An unknown kind is kept as a note that names it.
			e.Event = "note"
			e.Name = bound(rep.Kind)
		}
		r.add(e)
		r.reported++
	}
	if malformed > 0 {
		r.add(Event{Event: "note", Step: "lane", Body: fmt.Sprintf("%d lines of %s from the %s are not JSON records", malformed, TraceFile, step)})
	}
	if dropped > 0 {
		r.add(Event{Event: "note", Step: "lane", Body: fmt.Sprintf("%d records of %s from the %s exceed the %d-record bound", dropped, TraceFile, step, maxTraceRecords)})
	}
}

// vars are the fields a command template may use.
type vars struct {
	PromptFile, ScentFile, OutDir, Workspace       string
	LaneFile, Reasoning, SystemPrompt              string
	SystemPromptFile, MCPConfigFile, SkillsDir     string
	ProofDir                                       string
	Tools                                          []string
	Model, Effort, Skill, Prompt, ContextPolicy    string
	Intent, Checkpoint, Brief, Harness, RunnerName string
}

func render(argv []string, v vars) ([]string, error) {
	out := make([]string, len(argv))
	for i, a := range argv {
		t, err := template.New("arg").Option("missingkey=error").Parse(a)
		if err != nil {
			return nil, fmt.Errorf("command template %q: malformed", a)
		}
		var b bytes.Buffer
		if err := t.Execute(&b, v); err != nil {
			return nil, fmt.Errorf("command template %q: unknown field", a)
		}
		out[i] = b.String()
	}
	return out, nil
}

// Execute runs one lane: provision, harness, verifier, collect, tear down,
// pack. It returns an error only when no Capsule could be produced at all;
// a harness that fails or times out still yields a Capsule, with a failing
// verdict rather than a missing one.
func Execute(ctx context.Context, runner Runner, spec Spec) (res *Result, err error) {
	external := ExternalVerifier(spec.Lane)
	if external {
		if err := Validate(spec.Lane); err != nil {
			return nil, err
		}
		if spec.VerifyOnly {
			return nil, fmt.Errorf("external verification requires a builder")
		}
	}
	if s := spec.Lane.Sandbox; s != nil && s.TTLSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(s.TTLSec)*time.Second)
		defer cancel()
	}
	now := spec.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	checkpoint, err := capsule.NewCheckpoint(started)
	if err != nil {
		return nil, err
	}
	if spec.Harness.Timeout <= 0 {
		spec.Harness.Timeout = DefaultHarnessTimeout
	}
	if spec.Verifier.Timeout <= 0 {
		spec.Verifier.Timeout = DefaultVerifierTimeout
	}
	var ws Workspace
	if spec.Remote != nil {
		cloner, ok := runner.(Cloner)
		if !ok {
			return nil, fmt.Errorf("runner %s cannot provision without a local checkout", runner.Name())
		}
		ws, err = cloner.ProvisionRemote(ctx, *spec.Remote, spec.BaseSHA)
	} else {
		ws, err = runner.Provision(ctx, spec.RepoDir, spec.BaseSHA)
	}
	if err != nil {
		return nil, fmt.Errorf("runner %s: %w", runner.Name(), err)
	}
	defer func() {
		// Tear down even when interrupted. A sandbox that will not go away does
		// not undo a finished lane: the Capsule stands and the failure is reported.
		if terr := ws.Teardown(context.WithoutCancel(ctx)); terr != nil {
			if (external || spec.requireCleanup) && res != nil {
				os.RemoveAll(res.Dir)
				res, err = nil, fmt.Errorf("runner %s: cleanup: %w", runner.Name(), terr)
			} else if (external || spec.requireCleanup) && errors.Is(err, errRetryHarness) {
				err = fmt.Errorf("runner %s: cleanup: %w", runner.Name(), terr)
			} else if res != nil {
				res.Warning = fmt.Sprintf("runner %s: %s", runner.Name(), terr)
			} else {
				err = fmt.Errorf("runner %s: %w (cleanup: %w)", runner.Name(), err, terr)
			}
		}
	}()
	tree, err := ws.Tree(ctx)
	if err != nil {
		return nil, fmt.Errorf("runner %s: %w", runner.Name(), err)
	}
	rec := &recorder{checkpoint: checkpoint}
	rec.add(Event{Event: "start", BaseSHA: spec.BaseSHA, Tree: tree})

	v, env, prompt, err := prepareAgent(ctx, ws, spec, spec.Lane, checkpoint, "", runner.Name())
	if err != nil {
		return nil, err
	}
	if !spec.VerifyOnly && prompt != "" {
		rec.add(Event{Event: "prompt", Step: "lane", Body: bound(prompt)})
	}

	// Lanes run with Ring-0 paths read-only. Their blob IDs are recorded now
	// and compared after the verifier, independent of the diff.
	ring0 := map[string]string{} // path → blob at base
	var locked []string
	if spec.Ring0 != nil {
		listed := ws.Exec(ctx, []string{"git", "ls-files", "-s", "-z"}, nil, time.Minute)
		for _, rec := range strings.Split(string(listed.Stdout), "\x00") {
			meta, path, ok := strings.Cut(rec, "\t")
			f := strings.Fields(meta)
			if !ok || len(f) != 3 || !spec.Ring0(path) {
				continue
			}
			locked = append(locked, path)
			if f[0] != "120000" { // a symlink's blob is its target text, not file content
				ring0[path] = f[1]
			}
		}
		if len(locked) > 0 {
			ws.Exec(ctx, append([]string{"chmod", "a-w", "--"}, locked...), nil, time.Minute)
		}
	}

	verdicts := []capsule.Verdict{}
	addVerdict := func(vd capsule.Verdict) {
		pass := vd.Pass
		seq := rec.add(Event{Event: "verdict", ID: vd.ID, Criterion: vd.Criterion, Pass: &pass})
		if vd.Evidence == "" {
			vd.Evidence = fmt.Sprintf("transcript:%d", seq)
		}
		verdicts = append(verdicts, vd)
	}

	// Harness. The boot phase ends here: everything before this line was
	// provisioning.
	booted := now()
	var traced []byte // the trace file as the harness left it
	var hres ExecResult
	hargv, herr := render(spec.Harness.Argv, v)
	if spec.VerifyOnly {
		// No harness: nothing authored here, only judged.
	} else if herr != nil || len(hargv) == 0 {
		hres = ExecResult{ExitCode: -1, Err: "harness command is not runnable"}
		if herr != nil {
			hres.Err = herr.Error()
		}
		rec.add(Event{Event: "output", Step: "harness", Line: hres.Err})
	} else {
		hres = ws.Exec(ctx, hargv, env, spec.Harness.Timeout)
	}
	// The execute phase is the harness and nothing else: it ends the moment
	// the subprocess exits, before a byte of what it reported is fetched or
	// parsed — a large trace is the lane's work to read, not the harness's.
	executed := now()
	if !spec.VerifyOnly && herr == nil && len(hargv) > 0 {
		rec.exec("harness", spec.Harness.Argv, hres)
		if raw, err := ws.Read(ctx, TraceFile); err == nil {
			rec.ingest("harness", raw, nil)
			traced = raw
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if spec.Retry && (hres.ExitCode == 75 || hres.ExitCode == 77) {
		return nil, errRetryHarness
	}
	switch {
	case hres.TimedOut:
		addVerdict(capsule.Verdict{ID: "harness", Criterion: "harness completes within its timeout", Pass: false,
			Evidence: fmt.Sprintf("timed out after %s", spec.Harness.Timeout)})
	case hres.ExitCode == 75 || hres.ExitCode == 77:
		addVerdict(capsule.Verdict{ID: "harness", Criterion: "harness did not report quota or refusal", Pass: false})
	case hres.Err != "":
		addVerdict(capsule.Verdict{ID: "harness", Criterion: "harness starts", Pass: false, Evidence: hres.Err})
	}

	var vres ExecResult
	if !external {
		// Verifier: run after the harness, whatever the harness did.
		_ = ws.Exec(ctx, []string{"rm", "-f", ws.OutDir() + "/" + capsule.MemberVerdicts}, nil, time.Minute)
		if lc := spec.AgentVerifier; lc != nil {
			spec.Brief = ""
			v, env, prompt, err = prepareAgent(ctx, ws, spec, *lc, checkpoint, "verifier-", runner.Name())
			if err != nil {
				return nil, err
			}
			if prompt != "" {
				rec.add(Event{Event: "prompt", Step: "verifier", Body: bound(prompt)})
			}
		}
		vargv, verr := render(spec.Verifier.Argv, v)
		if verr != nil || len(vargv) == 0 {
			vres = ExecResult{ExitCode: -1, Err: "verifier command is not runnable"}
			if verr != nil {
				vres.Err = verr.Error()
			}
			rec.add(Event{Event: "output", Step: "verifier", Line: vres.Err})
		} else {
			vres = ws.Exec(ctx, vargv, env, spec.Verifier.Timeout)
			rec.exec("verifier", spec.Verifier.Argv, vres)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		written, rerr := ws.Read(ctx, capsule.MemberVerdicts)
		switch {
		case vres.TimedOut:
			// A verifier that exceeds its timeout fails, whatever it wrote.
			addVerdict(capsule.Verdict{ID: "verifier", Criterion: "verifier completes within its timeout", Pass: false,
				Evidence: fmt.Sprintf("timed out after %s", spec.Verifier.Timeout)})
		case vres.Err != "":
			addVerdict(capsule.Verdict{ID: "verifier", Criterion: "verifier starts", Pass: false, Evidence: vres.Err})
		case spec.AgentVerifier != nil && vres.ExitCode != 0:
			addVerdict(capsule.Verdict{ID: "verifier", Criterion: "agent verifier exits 0", Pass: false})
		case rerr == nil:
			var vs []capsule.Verdict
			if json.Unmarshal(written, &vs) != nil || len(vs) == 0 {
				addVerdict(capsule.Verdict{ID: "verifier", Criterion: "verifier writes a valid verdicts.json", Pass: false, Evidence: "verdicts.json is malformed or empty"})
				break
			}
			for _, vd := range vs {
				if strings.TrimSpace(vd.ID) == "" || strings.TrimSpace(vd.Criterion) == "" {
					addVerdict(capsule.Verdict{ID: "verifier", Criterion: "verifier writes a valid verdicts.json", Pass: false, Evidence: "a verdict lacks id or criterion"})
					continue
				}
				addVerdict(vd)
			}
		case errors.Is(rerr, fs.ErrNotExist):
			// No verdicts.json: the exit code becomes a single criterion.
			vd := capsule.Verdict{ID: "verifier", Criterion: "verifier exits 0", Pass: vres.ExitCode == 0}
			if !vd.Pass {
				vd.Evidence = fmt.Sprintf("exit %d: %s", vres.ExitCode, lastLine(vres.Output))
			}
			addVerdict(vd)
		default:
			addVerdict(capsule.Verdict{ID: "verifier", Criterion: "verdicts.json is readable", Pass: false, Evidence: "cannot read verdicts.json"})
		}
		if raw, err := ws.Read(ctx, TraceFile); err == nil {
			rec.ingest("verifier", raw, traced)
		}
	} else if hres.ExitCode != 0 && len(verdicts) == 0 {
		addVerdict(capsule.Verdict{ID: "harness", Criterion: "builder exits 0", Pass: false})
	}
	verified := now()

	diff, err := ws.Diff(ctx)
	if err != nil {
		return nil, fmt.Errorf("runner %s: %w", runner.Name(), err)
	}
	if spec.Ring0 != nil {
		changed := map[string]bool{}
		for _, t := range capsule.TouchedPaths(diff) {
			if spec.Ring0(t.Path) {
				changed[t.Path] = true
			}
		}
		// Second, independent check: hash the files as they are on disk, with
		// no filters, and compare with the base blobs.
		for _, path := range locked {
			want, ok := ring0[path]
			if !ok {
				continue
			}
			h := ws.Exec(ctx, []string{"git", "hash-object", "--no-filters", "--", path}, nil, time.Minute)
			if h.ExitCode != 0 || strings.TrimSpace(string(h.Stdout)) != want {
				changed[path] = true
			}
		}
		touched := make([]string, 0, len(changed))
		for path := range changed {
			touched = append(touched, path)
		}
		sort.Strings(touched)
		if len(touched) > 0 {
			addVerdict(capsule.Verdict{ID: "ring0", Criterion: "lane leaves Ring-0 paths unchanged", Pass: false, Evidence: "changed: " + strings.Join(touched, ", ")})
		}
	}

	var headTree string
	var handoff []byte
	if external && len(verdicts) == 0 {
		headTree, err = ws.HeadTree(ctx)
		if err != nil || !gitObjectID.MatchString(headTree) {
			return nil, fmt.Errorf("runner %s: cannot record builder head tree", runner.Name())
		}
		handoff, _ = json.Marshal(externalWork{HeadTree: headTree, Brief: spec.Brief})
		spec.Tags = append(append([]string{}, spec.Tags...), pendingExternal)
	}

	metrics := capsule.Metrics{}
	if raw, err := ws.Read(ctx, "usage.json"); err == nil {
		var u capsule.Usage
		if json.Unmarshal(raw, &u) == nil && (u.InputTokens > 0 || u.OutputTokens > 0) {
			metrics.Usage = &u
			if spec.Price != nil {
				// Cost comes from reported usage and the price table; never estimated.
				cost := float64(u.InputTokens)/1e6*spec.Price.InputPerMTok + float64(u.OutputTokens)/1e6*spec.Price.OutputPerMTok
				metrics.CostUSD = &cost
			}
		}
	}
	// Artifacts: what the lane leaves behind besides this transcript.
	artifact := func(path string, data []byte) {
		sum := sha256.Sum256(data)
		size := int64(len(data))
		rec.add(Event{Event: "artifact", Step: "lane", Path: path, SHA256: hex.EncodeToString(sum[:]), Size: &size})
	}
	artifact(capsule.MemberDiff, diff)
	artifact("proof/harness.log", hres.Output)
	if !external {
		artifact("proof/verifier.log", vres.Output)
	}
	// Proof the harness and verifier left in $CHIMERA_OUT/proof: screened,
	// then sealed as members like everything else, so the push gate, the
	// conditional PUT and the readback hash cover it too.
	var proof []ProofFile
	if perr := ws.Proof(ctx, func(r io.Reader) error {
		kept, refused, err := collectProof(r, spec.ProofGate)
		proof = kept
		for _, why := range refused {
			rec.add(Event{Event: "note", Step: "lane", Body: "proof not kept: " + why})
		}
		return err
	}); perr != nil {
		proof = nil
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rec.add(Event{Event: "note", Step: "lane", Body: "proof not kept: " + perr.Error()})
	}
	for _, p := range proof {
		artifact(ProofDir+"/"+p.Path, p.Data)
	}

	// Seal everything the timing does not depend on before the clock stops:
	// the transcript is serialized and compressed, every member written and
	// hashed. What remains after the clock is the timing itself — the phase
	// records and metrics.json, a few hundred bytes that cannot hold their own
	// duration — appended as a second zstd frame and hashed forward.
	dir, err := os.MkdirTemp("", "chimera-capsule-")
	if err != nil {
		return nil, fmt.Errorf("cannot create capsule directory")
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	encode := func(events []Event) []byte {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		for _, e := range events {
			enc.Encode(e)
		}
		return b.Bytes()
	}
	sealer := capsule.NewSealer(dir)
	body := len(rec.events)
	vjson, _ := json.MarshalIndent(verdicts, "", "  ")
	for _, m := range []struct {
		name string
		data []byte
	}{
		{capsule.MemberTranscript, capsule.Zstd(encode(rec.events))},
		{capsule.MemberDiff, diff},
		{capsule.MemberVerdicts, append(vjson, '\n')},
		{"proof/harness.log", hres.Output},
	} {
		if err = sealer.Write(m.name, m.data); err != nil {
			return nil, err
		}
	}

	if !external {
		if err = sealer.Write("proof/verifier.log", vres.Output); err != nil {
			return nil, err
		}
	}
	if handoff != nil {
		if err = sealer.Write(externalHandoffMember, handoff); err != nil {
			return nil, err
		}
	}
	members := make([]capsule.Member, 0, len(proof))
	for _, p := range proof {
		if err = sealer.Write(ProofDir+"/"+p.Path, p.Data); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(p.Data)
		members = append(members, capsule.Member{Path: ProofDir + "/" + p.Path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(p.Data))})
	}

	// Timing: four boundaries of one clock, so the phases sum to the total.
	ended := now()
	metrics.WallMS = ended.Sub(started).Milliseconds()
	timing := capsule.Timing{
		BootMS: booted.Sub(started).Milliseconds(), ExecuteMS: executed.Sub(booted).Milliseconds(),
		VerifyMS: verified.Sub(executed).Milliseconds(),
	}
	timing.CollectMS = metrics.WallMS - timing.BootMS - timing.ExecuteMS - timing.VerifyMS
	if !spec.QueuedAt.IsZero() && started.After(spec.QueuedAt) {
		timing.QueuedMS = started.Sub(spec.QueuedAt).Milliseconds()
	}
	scope := capsule.DiffScope(diff)
	baseMS, perLineMS := spec.Budget.ms()
	timing = timing.Judge(scope, baseMS, perLineMS)
	metrics.Timing, metrics.Scope = &timing, &scope
	for _, name := range capsule.Phases {
		ms, _ := timing.Phase(name)
		rec.add(Event{Event: "phase", Step: "lane", Name: name, WallMS: &ms})
	}
	rec.add(Event{Event: "end"})

	mjson, _ := json.MarshalIndent(metrics, "", "  ")
	if err = sealer.Append(capsule.MemberTranscript, capsule.Zstd(encode(rec.events[body:]))); err != nil {
		return nil, err
	}
	if err = sealer.Write(capsule.MemberMetrics, append(mjson, '\n')); err != nil {
		return nil, err
	}
	addr, err := sealer.Seal(capsule.Meta{
		Intent: spec.Intent, Checkpoint: checkpoint, Repo: spec.Repo, BaseSHA: spec.BaseSHA, Lane: spec.Lane,
		StartedAt: started, EndedAt: ended, Tags: spec.Tags,
	})
	if err != nil {
		return nil, err
	}
	return &Result{Dir: dir, Address: addr, Checkpoint: checkpoint, BaseSHA: spec.BaseSHA, Tree: tree, Verdicts: verdicts,
		Metrics: metrics, Diff: diff, Transcript: rec.events, Tags: spec.Tags, HeadTree: headTree, Proof: members}, nil
}

func lastLine(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	l := strings.Join(strings.Fields(lines[len(lines)-1]), " ")
	if r := []rune(l); len(r) > 160 {
		l = string(r[:159]) + "…"
	}
	return l
}
