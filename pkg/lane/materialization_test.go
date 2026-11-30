package lane

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"chimera/pkg/capsule"
)

func TestM4_2_BoatMaterialization(t *testing.T) {
	dir, base := fixture(t)
	root := t.TempDir()
	t.Setenv("FAKE_BOAT_ROOT", root)
	bin := filepath.Join(root, "boat")
	script := strings.Replace(fakeBoat, "  new)", `  new)
    printf '%s\n' "$*" >> "$FAKE_BOAT_ROOT/flags"
    echo '{"event":"starting"}'`, 1)
	script = strings.Replace(script, "  scp)", `  scp)
    test "${FAIL_SCP:-}" != 1 || exit 1`, 1)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	lc := capsule.LaneConfig{SystemPrompt: "Review.", Skills: []string{"review"}, Tools: []string{"read"},
		MCPs:    []capsule.MCP{{Name: "notes", Command: "notes", EnvRefs: map[string]string{"NOTES_AUTH": "notes"}}},
		Sandbox: &capsule.Sandbox{Environment: "acme-a", Creds: []string{"notes"}, NetworkPolicy: "deny", TTLSec: 90}}
	r, err := ConfigureRunner(Boat{Command: bin}, lc.Sandbox)
	if err != nil {
		t.Fatal(err)
	}
	h := Command{Argv: []string{"sh", "-ec", `
test "$(cat "$1")" = "$2"
test "$2" = Review.
test "$(cat "$3")" = '[{"command":"notes","env_refs":{"NOTES_AUTH":"notes"},"name":"notes"}]'
test "$(cat "$4/manifest.json")" = '["review"]'
test "$5" = read
`, "test", "{{.SystemPromptFile}}", "{{.SystemPrompt}}", "{{.MCPConfigFile}}", "{{.SkillsDir}}", "{{index .Tools 0}}"}}
	spec := Spec{Intent: "task:" + strings.Repeat("a", 64), Repo: "example", RepoDir: dir, BaseSHA: base, Lane: lc, VerifyOnly: true, Verifier: h}
	res, err := Execute(context.Background(), r, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(res.Dir)
	if !res.Passed() {
		t.Fatalf("materialization checks failed: %+v", res.Verdicts)
	}
	t.Setenv("FAIL_SCP", "1")
	if _, err := (Boat{Command: bin}).Provision(context.Background(), dir, base); err == nil {
		t.Fatal("expected provisioning failure")
	}
	flags, _ := os.ReadFile(filepath.Join(root, "flags"))
	want := "--json --no-snapshots --ttl 90 --network deny --environment acme-a\n--json --no-snapshots --ttl 3600 --network environment --no-env\n"
	log, _ := os.ReadFile(filepath.Join(root, "calls.log"))
	if string(flags) != want || strings.Count(string(log), "deleted bx_fake") != 2 {
		t.Fatalf("flags or teardown incorrect: %s\n%s", flags, log)
	}
}
