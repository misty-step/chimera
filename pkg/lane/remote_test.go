package lane

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// upstream is a fixture repository with a commit after base, so a lane that
// silently used the remote's HEAD instead of base would be caught.
func upstream(t *testing.T) (dir, base, head string) {
	t.Helper()
	dir, base = fixture(t)
	if err := os.WriteFile(filepath.Join(dir, "later.txt"), []byte("after base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "after base")
	git(t, dir, "tag", "-a", "v1", "-m", "release", base)
	return dir, base, git(t, dir, "rev-parse", "HEAD")
}

func TestM1_4_ResolveRemoteBaseUsesLsRemote(t *testing.T) {
	dir, base, head := upstream(t)
	src := Remote{URL: "file://" + dir}
	ctx := context.Background()
	for rev, want := range map[string]string{"": head, "HEAD": head, "main": head, "refs/heads/main": head, "v1": base, base: base} {
		got, err := ResolveRemoteBase(ctx, src, rev)
		if err != nil || got != want {
			t.Errorf("rev %q: got %q (%v), want %q", rev, got, err, want)
		}
	}
	for _, rev := range []string{"missing", base[:12], "--upload-pack=x", "ma*"} {
		if got, err := ResolveRemoteBase(ctx, src, rev); err == nil {
			t.Errorf("rev %q resolved to %q", rev, got)
		}
	}
	for _, bad := range []string{"https://user:pw@example.com/acme/widget.git", "https://tok@example.com/acme/widget.git", "https://example.com/acme/widget.git?x=1",
		"ssh://git:pw@example.com/acme/widget.git", "file://host/acme", "ftp://example.com/acme.git", "acme/widget", "https://example.com/", "file:///tmp/a b"} {
		if err := CheckRemoteURL(bad); err == nil {
			t.Errorf("accepted clone URL %q", bad)
		}
	}
	for _, good := range []string{"https://example.com/acme/widget.git", "ssh://git@example.com/acme/widget.git", "file://" + dir} {
		if err := CheckRemoteURL(good); err != nil {
			t.Errorf("rejected clone URL %q: %v", good, err)
		}
	}
}

func TestM1_4_WorktreeFreeLaneClonesExactBase(t *testing.T) {
	dir, base, _ := upstream(t)
	deps, _ := testDeps(t)
	local := cell(dir, base, "good-agent", goodHarness)
	remote := local
	remote.Fixture.RepoDir, remote.Fixture.Remote = "", &Remote{URL: "file://" + dir}
	rep := mustRun(t, Plan{ID: "remote", K: 1, Cells: []Cell{local, remote}}, deps)
	l, r := rep.Cells[0].Lanes[0], rep.Cells[1].Lanes[0]
	if !r.Pass || r.Capsule == "" || r.Error != "" {
		t.Fatalf("worktree-free lane: %+v", r)
	}
	// Same base, same tree, byte-identical diff: the source of the checkout
	// is invisible to the evidence.
	if r.BaseSHA != base || r.Tree != git(t, dir, "rev-parse", base+"^{tree}") || !bytes.Equal(r.Diff, l.Diff) {
		t.Fatalf("remote lane differs from local: base %s tree %s\n%s\n---\n%s", r.BaseSHA, r.Tree, r.Diff, l.Diff)
	}
	if strings.Contains(string(r.Diff), "later.txt") {
		t.Fatal("lane started from the remote HEAD, not base")
	}
	// The source repository gained no worktree.
	if wt := git(t, dir, "worktree", "list"); strings.Contains(wt, "\n") {
		t.Fatalf("worktree left behind: %s", wt)
	}

	// A base the remote does not have is a lane with no Capsule.
	missing := remote
	missing.Fixture.BaseSHA = strings.Repeat("e", 40)
	rep = mustRun(t, Plan{ID: "remote", K: 1, Cells: []Cell{missing}}, deps)
	if m := rep.Cells[0].Lanes[0]; m.Capsule != "" || !strings.Contains(m.Error, "clone failed") {
		t.Fatalf("missing base: %+v", m)
	}

	// A runner that cannot clone refuses rather than falling back to a checkout.
	_, err := Execute(context.Background(), teardownErrorRunner{Runner: Local{}}, Spec{Remote: remote.Fixture.Remote, BaseSHA: base, Harness: goodHarness})
	if err == nil || !strings.Contains(err.Error(), "cannot provision without a local checkout") {
		t.Fatalf("non-cloning runner: %v", err)
	}
}

func TestM1_4_BoatWorktreeFreeLaneClonesInSandbox(t *testing.T) {
	dir, base, _ := upstream(t)
	runner, root := boatFixture(t)
	const token = "tok-sentinel-value"
	src := Remote{URL: "file://" + dir, Env: TokenEnv(token)}
	c := cell("", base, "good-agent", goodHarness)
	c.Fixture.Remote, c.Lane.Runner = &src, "boat"
	deps, _ := testDeps(t)
	deps.Runner = func(string) (Runner, error) { return runner, nil }
	rep := mustRun(t, Plan{ID: "remote", K: 1, Cells: []Cell{c}}, deps)
	l := rep.Cells[0].Lanes[0]
	if !l.Pass || l.Capsule == "" || l.Tree != git(t, dir, "rev-parse", base+"^{tree}") {
		t.Fatalf("boat worktree-free lane: %+v", l)
	}
	stages, _ := os.ReadFile(filepath.Join(root, "stages.log"))
	if !strings.HasPrefix(string(stages), "ssh\nclone\nseed\n") || strings.Contains(string(stages), "archive") {
		t.Fatalf("stages: %q", stages)
	}
	// The host's forge credential never reaches the sandbox.
	scripts, _ := os.ReadFile(filepath.Join(root, "scripts.log"))
	enc := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	if strings.Contains(string(scripts), token) || strings.Contains(string(scripts), enc) || strings.Contains(string(scripts), "extraHeader") {
		t.Fatal("forge token was sent to the sandbox")
	}
	if left, _ := filepath.Glob(filepath.Join(root, "bx_*")); len(left) != 0 {
		t.Fatalf("sandboxes left behind: %v", left)
	}

	// A clone that fails tears the sandbox down and says so, without diagnostics.
	_, err := runner.ProvisionRemote(context.Background(), Remote{URL: "file://" + dir}, strings.Repeat("e", 40))
	if err == nil || err.Error() != "boat clone failed" {
		t.Fatalf("missing base: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "bx_fake1")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("sandbox not removed: %v", err)
	}
}
