// Package lane implements the Lane and the Bench (PRODUCT.md §2.2): one
// engine that turns (Intent, LaneConfig) into a Capsule on an isolated,
// ephemeral sandbox. A production run is a Bench of K=1.
package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/gitx"
)

// Runner is the only sandbox abstraction. It provisions a workspace at
// (repo, base_sha); the workspace executes commands, collects artifacts, and
// tears down.
type Runner interface {
	Name() string
	Provision(ctx context.Context, repoDir, baseSHA string) (Workspace, error)
}

// Workspace is one provisioned sandbox.
type Workspace interface {
	// Dir is the checked-out tree as commands inside the sandbox see it.
	Dir() string
	// OutDir is a scratch directory outside the tree: the prompt and scent go
	// in; verdicts.json and usage.json come out.
	OutDir() string
	Put(ctx context.Context, name string, data []byte) error
	// Read returns a file from OutDir, or fs.ErrNotExist.
	Read(ctx context.Context, name string) ([]byte, error)
	// Exec runs argv in Dir. A command that outlives timeout is killed.
	Exec(ctx context.Context, argv, env []string, timeout time.Duration) ExecResult
	// Tree returns the Git tree hash of the checkout as provisioned.
	Tree(ctx context.Context) (string, error)
	// Diff returns base_sha..result in git format with full blob IDs.
	Diff(ctx context.Context) ([]byte, error)
	// HeadTree returns the post-image tree ID from the private index built by Diff.
	HeadTree(ctx context.Context) (string, error)
	// Proof streams OutDir/proof to consume as a tar archive whose entries
	// are under proof/; with no proof directory the stream is empty. The
	// transfer is not subject to the command output cap.
	Proof(ctx context.Context, consume func(io.Reader) error) error
	Teardown(ctx context.Context) error
}

// ExecResult is what one command did.
type ExecResult struct {
	ExitCode int
	Stdout   []byte // stdout alone, capped: what a caller parses
	// StdoutTruncated is set when Stdout hit the cap; a caller parsing it
	// must refuse rather than use a partial answer.
	StdoutTruncated bool
	Output          []byte // stdout and stderr, interleaved, capped
	TimedOut        bool
	WallMS          int64
	Err             string // why the command could not run at all; "" otherwise
}

// maxOutput caps captured output per command.
const maxOutput = 4 << 20

// capWriter is a bounded buffer. stdout and stderr are copied by separate
// goroutines into the same combined writer, so writes are serialized.
type capWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := maxOutput - w.buf.Len(); room < len(p) {
		if room > 0 {
			w.buf.Write(p[:room])
		}
		w.truncated = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *capWriter) bytes() []byte {
	if w.truncated {
		return append(w.buf.Bytes(), []byte("\n[output truncated]\n")...)
	}
	return w.buf.Bytes()
}

// run executes one process with a timeout, killing its whole process group
// when the timeout or the parent context fires.
func run(ctx context.Context, dir string, argv, env []string, timeout time.Duration) ExecResult {
	return runWithStdin(ctx, dir, argv, env, timeout, nil)
}

func runWithStdin(ctx context.Context, dir string, argv, env []string, timeout time.Duration, stdin io.Reader) ExecResult {
	if len(argv) == 0 {
		return ExecResult{ExitCode: -1, Err: "empty command"}
	}
	tctx := ctx
	cancel := func() {}
	if timeout > 0 {
		tctx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()
	cmd := exec.CommandContext(tctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = stdin
	var out, stdout capWriter
	cmd.Stdout, cmd.Stderr = io.MultiWriter(&out, &stdout), &out
	setProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	err := cmd.Run()
	// Whatever happened, nothing the command started may outlive it.
	killProcessGroup(cmd)
	res := ExecResult{Output: out.bytes(), Stdout: stdout.buf.Bytes(), StdoutTruncated: stdout.truncated, WallMS: time.Since(start).Milliseconds()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.Is(err, exec.ErrWaitDelay) && tctx.Err() == nil:
		// The command exited but a child it left behind held the output pipe
		// open. The command's own exit status stands.
		if cmd.ProcessState != nil {
			res.ExitCode = cmd.ProcessState.ExitCode()
		}
	case tctx.Err() != nil:
		res.TimedOut = ctx.Err() == nil
		res.ExitCode = -1
		if !res.TimedOut {
			res.Err = "interrupted"
		}
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	default:
		res.ExitCode = -1
		res.Err = "cannot start " + filepath.Base(argv[0])
	}
	return res
}

// baseEnv is the process environment minus Chimera's own secrets, which no
// harness or verifier needs and no transcript should be able to echo.
func baseEnv() []string {
	env := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CHIMERA_S3_") || strings.HasPrefix(kv, "CHIMERA_FORGE_") || strings.HasPrefix(kv, "CHIMERA_SERVE_") ||
			strings.HasPrefix(kv, "CHIMERA_INLET_TOKEN") || strings.HasPrefix(kv, "CHIMERA_SENTRY_") ||
			strings.HasPrefix(kv, "CHIMERA_PROFILE_") || strings.HasPrefix(kv, "BOAT_API_KEY=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// Local runs lanes in a temporary git worktree of the repository. It is the
// adapter for development and tests.
type Local struct{}

func (Local) Name() string { return "local" }

type localWS struct {
	repoDir, root, tree, out, base string
}

// Provision implements Runner with `git worktree add --detach`.
func (Local) Provision(ctx context.Context, repoDir, baseSHA string) (Workspace, error) {
	root, err := os.MkdirTemp("", "chimera-lane-")
	if err != nil {
		return nil, fmt.Errorf("cannot create lane directory")
	}
	ws := &localWS{repoDir: repoDir, root: root, tree: filepath.Join(root, "tree"), out: filepath.Join(root, "out"), base: baseSHA}
	if err := os.Mkdir(ws.out, 0o755); err != nil {
		os.RemoveAll(root)
		return nil, fmt.Errorf("cannot create lane directory")
	}
	if _, err := gitx.Run(ctx, repoDir, "worktree", "add", "--quiet", "--detach", ws.tree, baseSHA); err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	return ws, nil
}

func (w *localWS) Dir() string    { return w.tree }
func (w *localWS) OutDir() string { return w.out }

func (w *localWS) Put(_ context.Context, name string, data []byte) error {
	if !fs.ValidPath(name) || name == "." {
		return fmt.Errorf("invalid output path")
	}
	dst := filepath.Join(w.out, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("cannot create output directory")
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return fmt.Errorf("cannot write %s", name)
	}
	return nil
}

func (w *localWS) Read(_ context.Context, name string) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fmt.Errorf("invalid output path")
	}
	return os.ReadFile(filepath.Join(w.out, filepath.FromSlash(name)))
}

func (w *localWS) Exec(ctx context.Context, argv, env []string, timeout time.Duration) ExecResult {
	return run(ctx, w.tree, argv, append(baseEnv(), env...), timeout)
}

func (w *localWS) Tree(ctx context.Context) (string, error) {
	return gitx.RevParse(ctx, w.tree, "HEAD^{tree}")
}

// diffArgs is the one way Chimera renders a lane's diff. Every option that
// ambient or harness-written Git config could change is pinned, so the same
// tree change gives the same bytes on any machine.
func diffArgs(base string) []string {
	return []string{"-c", "core.quotePath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
		"diff", "--cached", "--full-index", "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color",
		"--src-prefix=a/", "--dst-prefix=b/", base}
}

// Diff stages the whole tree into a private index seeded from the base
// commit, so flags a harness set on the checkout's own index
// (skip-worktree, assume-unchanged) cannot hide a change.
func (w *localWS) Diff(ctx context.Context) ([]byte, error) {
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(w.root, "diff.index")}
	if _, err := gitx.RunInput(ctx, w.tree, nil, env, "read-tree", w.base); err != nil {
		return nil, err
	}
	if _, err := gitx.RunInput(ctx, w.tree, nil, env, "add", "-A"); err != nil {
		return nil, err
	}
	return gitx.RunInput(ctx, w.tree, nil, env, diffArgs(w.base)...)
}

func (w *localWS) HeadTree(ctx context.Context) (string, error) {
	out, err := gitx.RunInput(ctx, w.tree, nil, []string{"GIT_INDEX_FILE=" + filepath.Join(w.root, "diff.index")}, "write-tree")
	return strings.TrimSpace(string(out)), err
}

func (w *localWS) Teardown(ctx context.Context) error {
	var err error
	if w.repoDir != "" {
		// A worktree-free lane has a private clone and no worktree to remove.
		_, err = gitx.Run(ctx, w.repoDir, "worktree", "remove", "--force", w.tree)
	}
	// Ring-0 files were made read-only; make the scratch tree removable.
	filepath.WalkDir(w.root, func(p string, d fs.DirEntry, werr error) error {
		if werr == nil && d.IsDir() {
			os.Chmod(p, 0o755)
		}
		return nil
	})
	if rerr := os.RemoveAll(w.root); err == nil && rerr != nil {
		err = fmt.Errorf("cannot remove lane directory")
	}
	if w.repoDir != "" {
		gitx.Run(ctx, w.repoDir, "worktree", "prune")
	}
	return err
}

// Boat runs lanes in a remote ephemeral sandbox through its CLI. Every
// interaction is one invocation of Command: new, ssh, delete.
type Boat struct {
	Command string   // executable name; "boat" when empty
	Env     []string // isolated CLI environment when non-nil (except HOME, allocated per sandbox)
	sandbox *capsule.Sandbox
}

func (Boat) Name() string { return "boat" }

func (b Boat) bin() string {
	if b.Command == "" {
		return "boat"
	}
	return b.Command
}

var boatIDRE = regexp.MustCompile(`^bx_[A-Za-z0-9]+$`)
var gitObjectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

const boatRoot = "chimera-lane"

type boatWS struct {
	bin, id, home, cliHome, base string
	env                          []string
}

// Provision creates a sandbox and seeds it with the tree at baseSHA.
func (b Boat) Provision(ctx context.Context, repoDir, baseSHA string) (Workspace, error) {
	return b.provision(ctx, func(ws *boatWS) error { return ws.uploadTree(ctx, repoDir, baseSHA) })
}

// provision creates a sandbox, lets fill write the base tree into
// chimera-lane/tree, and seeds the checkout from it.
func (b Boat) provision(ctx context.Context, fill func(*boatWS) error) (_ Workspace, err error) {
	s := capsule.Sandbox{}
	if b.sandbox != nil {
		s = *b.sandbox
	}
	if s.TTLSec == 0 {
		s.TTLSec = 3600
	}
	if s.NetworkPolicy == "" {
		s.NetworkPolicy = "environment"
	}
	args := []string{"new", "--json", "--no-snapshots", "--ttl", strconv.Itoa(s.TTLSec), "--network", s.NetworkPolicy}
	if s.Environment == "" {
		args = append(args, "--no-env")
	} else {
		args = append(args, "--environment", s.Environment)
	}
	ws := &boatWS{bin: b.bin(), env: b.Env}
	if b.Env == nil {
		ws.env = baseEnv()
		// Unprofiled Boat still needs its control-plane credential, not the lane.
		if key, ok := os.LookupEnv("BOAT_API_KEY"); ok {
			ws.env = append(ws.env, "BOAT_API_KEY="+key)
		}
	} else {
		ws.cliHome, err = os.MkdirTemp("", "chimera-boat-")
		if err != nil {
			return nil, fmt.Errorf("cannot isolate boat CLI home")
		}
		ws.env = append(append([]string{}, b.Env...), "HOME="+ws.cliHome, "XDG_CONFIG_HOME="+ws.cliHome)
	}
	ws.env = append(ws.env, "BOAT_NO_UPDATE=1")
	if err := ctx.Err(); err != nil {
		os.RemoveAll(ws.cliHome)
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, ws.Teardown(context.WithoutCancel(ctx)))
		}
	}()
	// Once submitted, wait for the ID even if the caller cancels.
	created := ws.cli(context.WithoutCancel(ctx), 10*time.Minute, args...)
	for _, line := range bytes.Split(created.Stdout, []byte{'\n'}) {
		var reply struct{ ID string }
		if json.Unmarshal(line, &reply) == nil && boatIDRE.MatchString(reply.ID) {
			ws.id = reply.ID
			break
		}
	}
	if created.ExitCode != 0 || created.Err != "" || ws.id == "" {
		return nil, fmt.Errorf("boat new failed")
	}
	fail := func(what string) (Workspace, error) {
		return nil, fmt.Errorf("boat %s failed", what)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	home := ws.sh(ctx, time.Minute, "umask 077 && mkdir -p "+boatRoot+"/tree "+boatRoot+"/out && pwd")
	if home.ExitCode != 0 || home.Err != "" {
		return fail("ssh")
	}
	lines := strings.Split(strings.TrimSpace(string(home.Stdout)), "\n")
	ws.home = strings.TrimSpace(lines[len(lines)-1])
	if err := fill(ws); err != nil {
		return nil, err
	}
	seed := "cd " + boatRoot + "/tree && git init -q && git add -A && " +
		"git -c user.name=chimera -c user.email=chimera@example.com commit -q --allow-empty -m base && git rev-parse HEAD"
	r := ws.sh(ctx, 5*time.Minute, seed)
	ws.base = lastLine(r.Stdout)
	if r.ExitCode != 0 || r.Err != "" || !gitObjectID.MatchString(ws.base) {
		return fail("seed")
	}
	return ws, nil
}

// uploadTree pipes the compressed archive straight to SSH without buffering
// it. Both commands must succeed before Provision can seed the checkout.
func (w *boatWS) uploadTree(ctx context.Context, repoDir, baseSHA string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("boat archive failed")
	}
	defer reader.Close()
	defer writer.Close()

	archive := exec.CommandContext(ctx, "git", "archive", "--format=tar.gz", baseSHA)
	archive.Dir = repoDir
	archive.Stdout = writer
	setProcessGroup(archive)
	if err := archive.Start(); err != nil {
		return fmt.Errorf("boat archive failed")
	}
	writer.Close() // Only Git keeps the write end open; SSH receives EOF when Git exits.

	result := w.shWithStdin(ctx, 0, "tar -xzf - -C "+boatRoot+"/tree", reader)
	reader.Close()
	uploadFailed := result.ExitCode != 0 || result.Err != ""
	archiveErr := archive.Wait()
	killProcessGroup(archive)
	// Closing the reader unblocks Git on a failed upload. A broken pipe
	// caused by SSH exiting is an upload failure, not a bad archive.
	if archiveErr != nil && !(uploadFailed && archiveBrokenPipe(archiveErr)) {
		return fmt.Errorf("boat archive failed")
	}
	if uploadFailed {
		return fmt.Errorf("boat upload failed")
	}
	return nil
}

// sh runs one shell command line in the sandbox. It is passed as a single
// argument so that the remote shell, not the local one, interprets it.
func (w *boatWS) sh(ctx context.Context, timeout time.Duration, script string) ExecResult {
	return w.shWithStdin(ctx, timeout, script, nil)
}

func (w *boatWS) shWithStdin(ctx context.Context, timeout time.Duration, script string, stdin io.Reader) ExecResult {
	return runWithStdin(ctx, "", []string{w.bin, "ssh", w.id, script}, w.env, timeout, stdin)
}

func (w *boatWS) cli(ctx context.Context, timeout time.Duration, args ...string) ExecResult {
	return run(ctx, "", append([]string{w.bin}, args...), w.env, timeout)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func (w *boatWS) Dir() string    { return w.home + "/" + boatRoot + "/tree" }
func (w *boatWS) OutDir() string { return w.home + "/" + boatRoot + "/out" }

func (w *boatWS) Put(ctx context.Context, name string, data []byte) error {
	if !fs.ValidPath(name) || name == "." {
		return fmt.Errorf("invalid output path")
	}
	dst := boatRoot + "/out/" + filepath.ToSlash(name)
	script := "umask 077 && "
	if path.Dir(dst) != boatRoot+"/out" {
		script += "mkdir -p -- " + shellQuote(path.Dir(dst)) + " && "
	}
	r := w.shWithStdin(ctx, 5*time.Minute, script+"cat > "+shellQuote(dst), bytes.NewReader(data))
	if r.ExitCode != 0 || r.Err != "" {
		return fmt.Errorf("boat upload failed")
	}
	return nil
}

func (w *boatWS) Read(ctx context.Context, name string) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fmt.Errorf("invalid output path")
	}
	p := shellQuote(boatRoot + "/out/" + filepath.ToSlash(name))
	// Boat may report both SSH failures and nonzero remote exit codes as
	// exit 1. Report absence explicitly on a successful SSH call instead.
	probe := w.sh(ctx, time.Minute, "test -f "+p+" || printf missing")
	if probe.ExitCode != 0 || probe.Err != "" {
		return nil, fmt.Errorf("boat ssh failed")
	}
	if string(probe.Stdout) == "missing" {
		return nil, fs.ErrNotExist
	}
	r := w.sh(ctx, 5*time.Minute, "cat "+p)
	if r.ExitCode != 0 || r.Err != "" {
		return nil, fmt.Errorf("boat ssh failed")
	}
	if r.StdoutTruncated {
		return nil, fmt.Errorf("output file exceeds the %d MiB transfer cap", maxOutput>>20)
	}
	return r.Stdout, nil
}

func (w *boatWS) Exec(ctx context.Context, argv, env []string, timeout time.Duration) ExecResult {
	var b strings.Builder
	b.WriteString("cd " + shellQuote(boatRoot+"/tree") + " && env")
	for _, kv := range env {
		b.WriteString(" " + shellQuote(kv))
	}
	for _, a := range argv {
		b.WriteString(" " + shellQuote(a))
	}
	return w.sh(ctx, timeout, b.String())
}

func (w *boatWS) Tree(ctx context.Context) (string, error) {
	r := w.sh(ctx, time.Minute, "cd "+boatRoot+"/tree && git rev-parse 'HEAD^{tree}'")
	out := strings.TrimSpace(string(r.Stdout))
	if r.ExitCode != 0 || len(out) < 40 {
		return "", fmt.Errorf("boat ssh failed")
	}
	return out[len(out)-40:], nil
}

func (w *boatWS) Diff(ctx context.Context) ([]byte, error) {
	var quoted []string
	for _, a := range diffArgs(w.base) {
		quoted = append(quoted, shellQuote(a))
	}
	script := "cd " + boatRoot + "/tree && export GIT_INDEX_FILE=\"$PWD/../diff.index\" && git read-tree " + w.base + " && git add -A && git " + strings.Join(quoted, " ")
	r := w.sh(ctx, 5*time.Minute, script)
	if r.ExitCode != 0 || r.Err != "" {
		return nil, fmt.Errorf("boat ssh failed")
	}
	if r.StdoutTruncated {
		return nil, fmt.Errorf("diff exceeds the %d MiB transfer cap", maxOutput>>20)
	}
	return r.Stdout, nil
}

func (w *boatWS) HeadTree(ctx context.Context) (string, error) {
	r := w.sh(ctx, time.Minute, "cd "+boatRoot+"/tree && GIT_INDEX_FILE=\"$PWD/../diff.index\" git write-tree")
	if r.ExitCode != 0 || r.Err != "" || r.StdoutTruncated {
		return "", fmt.Errorf("boat write-tree failed")
	}
	return lastLine(r.Stdout), nil
}

func (w *boatWS) Teardown(ctx context.Context) error {
	if w.cliHome != "" {
		defer os.RemoveAll(w.cliHome)
	}
	if w.id == "" {
		return nil
	}
	r := w.cli(ctx, 5*time.Minute, "delete", w.id, "--yes")
	if r.ExitCode != 0 || r.Err != "" {
		return fmt.Errorf("boat delete failed; sandbox %s may still exist", w.id)
	}
	return nil
}
