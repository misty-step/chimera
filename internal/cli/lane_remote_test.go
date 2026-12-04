package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"chimera/pkg/config"
)

// remoteFixture is an upstream repository with a commit after the one a lane
// should start from, plus a config whose harness fixes the typo and leaves a
// proof report behind.
func remoteFixture(t *testing.T) (repo, cfg, storeDir string) {
	t.Helper()
	repo = fixtureRepo(t, map[string]string{"greet.sh": "#!/bin/sh\necho helo\n", "verify/check.sh": greetVerifier})
	state := t.TempDir()
	storeDir = filepath.Join(state, "store")
	cfg = writeConfig(t, `store:
  endpoint: file://`+storeDir+`
ledger:
  path: `+filepath.Join(state, "ledger.db")+`
harnesses:
  proof-agent:
    command: ["sh", "-c", "sed -i.bak s/helo/hello/ greet.sh && rm greet.sh.bak && mkdir -p \"$CHIMERA_PROOF_DIR\" && printf '# Verdict\\nhello\\n' > \"$CHIMERA_PROOF_DIR/verdict.md\""]
    timeout: 30s
verifiers:
  default: { command: ["sh", "verify/check.sh"], timeout: 30s }
lanes:
  proof: { model: example-model, harness: proof-agent, runner: local }
`)
	return repo, cfg, storeDir
}

func TestM1_4_LaneRunsWithoutALocalCheckout(t *testing.T) {
	repo, cfg, storeDir := remoteFixture(t)
	head := gitOut(t, repo, "rev-parse", "HEAD")
	intent := "task:" + shaOf("worktree-free greeting")
	outside := t.TempDir() // not a git work tree
	url := "file://" + repo

	r := run(t, outside, nil, "lane", "--intent", intent, "--lane", "proof", "--repo", url, "--config", cfg, "--json")
	var res runResult
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil || r.code != ExitOK {
		t.Fatalf("worktree-free lane: %+v %v", r, err)
	}
	if res.Source != "remote" || !res.Pass || res.BaseSHA != head || res.Repo != repoFromURL(url) || res.Commit != "" {
		t.Fatalf("%+v", res)
	}
	// The proof report is a Capsule member, and its URI is where the store holds it.
	if len(res.Proof) != 1 || len(res.ProofURIs) != 1 || res.Proof[0].Path != "proof/verdict.md" || res.Proof[0].URI != res.ProofURIs[0] ||
		!strings.HasPrefix(res.ProofURIs[0], "file://"+storeDir+"/cas/sha256-") {
		t.Fatalf("proof: %+v %v", res.Proof, res.ProofURIs)
	}
	if b, err := os.ReadFile(strings.TrimPrefix(res.ProofURIs[0], "file://")); err != nil || string(b) != "# Verdict\nhello\n" {
		t.Fatalf("stored proof: %q %v", b, err)
	}
	// Nothing touched the upstream repository.
	if gitOut(t, repo, "rev-parse", "HEAD") != head || strings.Contains(gitOut(t, repo, "worktree", "list"), "\n") || gitOut(t, repo, "status", "--porcelain") != "" {
		t.Fatal("worktree-free lane touched the source repository")
	}

	// An explicit --base resolves on the remote: a branch, or a full SHA.
	first := gitOut(t, repo, "rev-list", "--max-parents=0", "HEAD")
	for _, base := range []string{"main", first} {
		b := run(t, outside, nil, "run", "--intent", intent, "--lane", "proof", "--repo", url, "--base", base, "--config", cfg, "--json")
		if err := json.Unmarshal([]byte(b.stdout), &res); err != nil || b.code != ExitOK || res.BaseSHA != gitOut(t, repo, "rev-parse", base) {
			t.Fatalf("--base %s: %+v", base, b)
		}
	}

	// Inside the checkout, without --repo, nothing changes: a local lane.
	l := run(t, repo, nil, "run", "--intent", intent, "--lane", "proof", "--config", cfg, "--json")
	if err := json.Unmarshal([]byte(l.stdout), &res); err != nil || l.code != ExitOK || res.Source != "local" || res.BaseSHA != head {
		t.Fatalf("local lane: %+v", l)
	}
	// Inside the checkout, a --repo URL or --remote still clones.
	in := run(t, repo, nil, "run", "--intent", intent, "--lane", "proof", "--repo", url, "--config", cfg, "--json")
	if err := json.Unmarshal([]byte(in.stdout), &res); err != nil || in.code != ExitOK || res.Source != "remote" {
		t.Fatalf("explicit remote inside a checkout: %+v", in)
	}
}

func TestM1_4_WorktreeFreeLaneRefusesWhatNeedsACheckout(t *testing.T) {
	repo, cfg, _ := remoteFixture(t)
	outside := t.TempDir()
	task := "task:" + shaOf("x")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--intent", "folio", "--repo", "file://" + repo}, ExitUsage, "folio needs a local checkout"},
		{[]string{"--intent", task, "--repo", "file://" + repo, "--apply"}, ExitUsage, "--apply: needs a local checkout"},
		{[]string{"--intent", task, "--repo", "https://user:pw@example.com/acme/widget.git"}, ExitUsage, "must not carry credentials"},
		{[]string{"--intent", task, "--repo", "file://" + repo, "--base", "no-such-branch"}, ExitError, "cannot resolve"},
		{[]string{"--intent", task}, ExitError, "run inside a git work tree or pass --repo"},
		{[]string{"--intent", task, "--remote", "--repo", "widget"}, ExitUsage, "must be owner/name"},
	} {
		args := append([]string{"run", "--lane", "proof", "--config", cfg}, tc.args...)
		r := run(t, outside, nil, args...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.want) || strings.Contains(r.stderr, "pw@") {
			t.Errorf("%v: %+v", tc.args, r)
		}
	}
}

func TestM1_4_CloneSourceResolution(t *testing.T) {
	for _, tc := range []struct {
		origin, repo string
		want         bool
	}{
		{"https://github.com/acme/widget.git", "acme/widget", true},
		{"git@github.com:Acme/Widget.git", "acme/widget", true},
		{"ssh://git@example.com/acme/widget", "acme/widget", true},
		{"/srv/git/acme/widget.git", "acme/widget", true},
		{"https://github.com/acme/widget-fork.git", "acme/widget", false},
		{"https://github.com/other/widget.git", "acme/widget", false},
	} {
		if got := originMatches(tc.origin, tc.repo); got != tc.want {
			t.Errorf("originMatches(%q, %q) = %v", tc.origin, tc.repo, got)
		}
	}
	for raw, want := range map[string]string{"https://example.com/acme/widget.git": "acme/widget", "file:///srv/git/acme/widget": "acme/widget", "file:///widget.git": "widget"} {
		if got := repoFromURL(raw); got != want {
			t.Errorf("repoFromURL(%q) = %q", raw, got)
		}
	}
	gh := &config.Config{Forge: config.Forge{Kind: "github"}, Secrets: map[string]string{"CHIMERA_FORGE_TOKEN": "t0k"}}
	if u, tok := forgeCloneURL(gh, "acme/widget"); u != "https://github.com/acme/widget.git" || tok != "t0k" {
		t.Errorf("github: %s %s", u, tok)
	}
	gh.Forge.API = "https://git.example.com/api/v3"
	if u, _ := forgeCloneURL(gh, "acme/widget"); u != "https://git.example.com/acme/widget.git" {
		t.Errorf("enterprise: %s", u)
	}
	gh.Forge.API = "https://api.github.com"
	if u, _ := forgeCloneURL(gh, "acme/widget"); u != "https://github.com/acme/widget.git" {
		t.Errorf("public api: %s", u)
	}
	// A forge that is not GitHub lends no token to a github.com URL.
	other := &config.Config{Forge: config.Forge{Kind: "git"}, Secrets: map[string]string{"CHIMERA_FORGE_TOKEN": "t0k"}}
	if _, tok := forgeCloneURL(other, "acme/widget"); tok != "" {
		t.Error("token sent to a forge it does not belong to")
	}
}
