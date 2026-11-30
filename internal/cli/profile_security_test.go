package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/secretscan"
)

func profileSecurityFixture(t *testing.T) (repo, cfg, store string) {
	t.Helper()
	repo = fixtureRepo(t, map[string]string{
		"PRODUCT.md":   "# product\n",
		"DESIGN.md":    "# design\n",
		"check-env.sh": `test -z "${CHIMERA_PROFILE_ACME_A_FORGE_TOKEN+x}${CHIMERA_PROFILE_ACME_A_BOAT_API_KEY+x}${BOAT_API_KEY+x}"`,
	})
	store = filepath.Join(t.TempDir(), "store")
	cfg = writeConfig(t, fmt.Sprintf(`
ledger: {path: '%[3]s'}
harnesses:
  probe:
    command: [sh, -ec, 'sh check-env.sh && touch harness-ran']
verifiers:
  default:
    command: [sh, -ec, 'test -f harness-ran && sh check-env.sh']
lanes:
  probe: {harness: probe, model: example-model}
profiles:
  acme-a:
    object_store: {endpoint: 'https://storage.acme-a.example.com:8443', bucket: acme-a-capsules}
    forge: {kind: github, repo: other-acme/widget}
    sandbox: {runner: local}
    lane: probe
  acme-b:
    object_store: {endpoint: 'file://%[1]s'}
    forge: {kind: git, dir: '%[2]s'}
    sandbox: {runner: local}
    lane: probe
`, store, repo, filepath.Join(t.TempDir(), "ledger.db")))
	return
}

func TestM4_2_LocalProfileDoesNotInheritCredentials(t *testing.T) {
	repo, cfg, _ := profileSecurityFixture(t)
	env := map[string]string{}
	for _, key := range []string{"CHIMERA_PROFILE_ACME_A_FORGE_TOKEN", "CHIMERA_PROFILE_ACME_A_BOAT_API_KEY", "BOAT_API_KEY"} {
		env[key] = genTerm(t)
		t.Setenv(key, env[key]) // The subprocess inherits from the real parent, not the CLI config lookup.
	}
	r := run(t, repo, env, "--config", cfg, "--profile", "acme-b", "run", "--intent", "folio", "--json")
	var got runResult
	if json.Unmarshal([]byte(r.stdout), &got) != nil || r.code != 0 || !got.Pass || got.Capsule == "" {
		t.Fatalf("profile harness/verifier probe did not pass (CLI exit %d)", r.code)
	}
}

func TestM4_2_FileGitProfileScreensAmbientSecrets(t *testing.T) {
	repo, cfg, store := profileSecurityFixture(t)
	env := map[string]string{
		"CHIMERA_S3_SECRET_ACCESS_KEY": genTerm(t),
		"CHIMERA_FORGE_TOKEN":          genTerm(t),
	}
	for key, term := range env {
		t.Run(key, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, map[string]string{capsule.MemberDiff: term + "\n"})
			checkpoint, err := capsule.NewCheckpoint(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := capsule.Pack(dir, capsule.Meta{Intent: "task:" + shaOf("profile gate"), Checkpoint: checkpoint}); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"capsule", "push", dir}, {"lint", "tenant-leak", filepath.Join(dir, capsule.MemberDiff)}} {
				r := run(t, repo, env, append([]string{"--config", cfg, "--profile", "acme-b", "--json"}, args...)...)
				if r.code != 1 || !strings.Contains(r.stdout, secretscan.RuleConfiguredSecret) || strings.Contains(r.stdout+r.stderr, term) {
					t.Fatalf("%s %s did not refuse the configured secret without echoing it (exit %d)", args[0], args[1], r.code)
				}
			}
		})
	}
	if files, err := os.ReadDir(store); !(os.IsNotExist(err) || err == nil && len(files) == 0) {
		t.Fatal("a refused capsule wrote to the store")
	}
}

func TestM4_2_LintScreensUnselectedProfileTerms(t *testing.T) {
	repo, cfg, _ := profileSecurityFixture(t)
	for _, term := range []string{"acme-a-capsules", "storage.acme-a.example.com", "other-acme"} {
		writeFiles(t, repo, map[string]string{"probe.txt": term + "\n"})
		r := run(t, repo, nil, "--config", cfg, "--profile", "acme-b", "--json", "lint", "tenant-leak", "probe.txt")
		if r.code != 1 || !strings.Contains(r.stdout, secretscan.RuleTenantTerm) || strings.Contains(r.stdout+r.stderr, term) {
			t.Fatalf("lint did not screen the unselected profile term without echoing it (exit %d)", r.code)
		}
	}
}
