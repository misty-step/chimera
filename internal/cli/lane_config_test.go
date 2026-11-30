package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"chimera/pkg/capsule"
	"chimera/pkg/config"
)

func TestM4_1_DeclarativeLane(t *testing.T) {
	repo, cfg, env := laneFixture(t)
	raw := `harness: good-agent
model: alpha-1
system_prompt: Review carefully.
reasoning: deliberate
skills: [edit, test]
mcps: [{name: notes, command: notes, env_refs: {NOTES_AUTH: notes}}]
tools: [read]
sandbox: {runner: local, ttl_sec: 45, network_policy: open}
verifier: {cross_family: true, model: beta-2, harness: good-agent}
`
	writeFiles(t, repo, map[string]string{"lane.yaml": raw, "same.yaml": strings.Replace(raw, "beta-2", "alpha-2", 1)})
	invoke := func(cmd, file string) result {
		return run(t, repo, env, cmd, "--lane-file", file, "--intent", "folio", "--config", cfg, "--json")
	}
	got := invoke("run", "lane.yaml")
	srv := testServer(t, repo, cfg, env, nil)
	http := call(t, "POST", srv.URL+"/v1/run", `{"flags":{"intent":"folio","lane-file":"lane.yaml"}}`, nil)
	for _, body := range []string{got.stdout, http.body} {
		var answer runResult
		if err := json.Unmarshal([]byte(body), &answer); err != nil || !answer.Pass || answer.Lane.Reasoning != "deliberate" || len(answer.Lane.MCPs) != 1 || answer.Lane.Verifier == nil || answer.Lane.Verifier.Model != "beta-2" {
			t.Fatalf("unexpected run result: %s", body)
		}
	}
	refusal := invoke("lane", "same.yaml")
	if got.code != 0 || http.status != 200 || refusal.code != 2 || !strings.Contains(refusal.stdout, "different model family") {
		t.Fatalf("CLI=%d HTTP=%d same family=%+v", got.code, http.status, refusal)
	}
}

func TestM4_1_DeclarativeSecretGate(t *testing.T) {
	repo, cfg, env := laneFixture(t)
	term := "acme-" + shaOf(t.TempDir())
	env["CHIMERA_FORGE_TOKEN"] = term
	for _, payload := range []string{
		`"system_prompt":"` + term + `"`,
		`"mcps":[{"name":"notes","command":"notes","args":["` + term + `"]}]`,
		`"sandbox":{"creds":["` + term + `"]}`,
	} {
		raw := `{"harness":"good-agent",` + payload + `}`
		r := run(t, repo, env, "run", "--config", cfg, "--intent", "folio", "--lane-json", raw, "--json")
		if r.code != 1 || !strings.Contains(r.stdout, "secret gate") || strings.Contains(r.stdout+r.stderr, term) {
			t.Fatalf("secret gate result: exit %d", r.code)
		}
	}
}

func TestM4_1_MatrixSealsFullLane(t *testing.T) {
	repo, cfg, env := laneFixture(t)
	writeFiles(t, repo, map[string]string{"bench.yaml": `
fixtures: [{repo: ., verifier: default}]
axes:
  harness: [good-agent]
  system_prompt: [Review., Review carefully.]
  reasoning: [deliberate, minimal]
  skills: [[edit], [edit, test]]
  sandbox.ttl_sec: [45]
`})
	r := run(t, repo, env, "bench", "--matrix", "bench.yaml", "--config", cfg, "--json")
	var report struct {
		Cells []struct {
			Lane  capsule.LaneConfig
			Lanes []struct{ Capsule string }
		}
	}
	if err := json.Unmarshal([]byte(r.stdout), &report); err != nil || r.code != 0 || len(report.Cells) != 8 {
		t.Fatalf("bench: %+v", r)
	}
	for _, cell := range report.Cells {
		dir := filepath.Join(t.TempDir(), "capsule")
		g := run(t, repo, env, "capsule", "get", cell.Lanes[0].Capsule, "--out", dir, "--config", cfg, "--json")
		l, err := capsule.Load(dir)
		if err != nil || g.code != 0 || l.Manifest.Lane.SystemPrompt != cell.Lane.SystemPrompt ||
			l.Manifest.Lane.Reasoning != cell.Lane.Reasoning || strings.Join(l.Manifest.Lane.Skills, ",") != strings.Join(cell.Lane.Skills, ",") || l.Manifest.Lane.Sandbox == nil || l.Manifest.Lane.Sandbox.TTLSec != 45 {
			t.Fatalf("capsule did not round-trip: %v", err)
		}
	}
}

func TestM4_2_ProfileFallbackAndIsolation(t *testing.T) {
	repo, cfg, env := laneFixture(t)
	base, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{75, 77} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			env := maps.Clone(env)
			a, b := t.TempDir(), t.TempDir()
			cfg := writeConfig(t, strings.Replace(string(base), "echo read {{.PromptFile}} and changed nothing", fmt.Sprintf("echo dirty > leaked && exit %d", status), 1)+fmt.Sprintf(`
runners: {boat: {}}
profiles:
  acme-a: {object_store: {endpoint: 'file://%s'}, forge: {kind: git, dir: '%s'}, sandbox: {environment: acme-a, creds: [notes]}, lane: remote}
  acme-b: {object_store: {endpoint: 'file://%s'}, forge: {kind: git, dir: '%s'}, sandbox: {runner: local}, lane: bad, fallbacks: [{harness: good-agent, model: winner}]}
  acme-incomplete: {lane: good}
`, a, a, b, repo))
			invoke := func(profile string, args ...string) result {
				return run(t, repo, env, append([]string{"--profile", profile, "--config", cfg, "--json"}, args...)...)
			}
			r := invoke("acme-b", "run", "--intent", "folio")
			var got runResult
			if json.Unmarshal([]byte(r.stdout), &got) != nil || r.code != 0 || !got.Pass || got.Lane.Model != "winner" {
				t.Fatalf("fallback failed: %+v", r)
			}
			out := filepath.Join(t.TempDir(), "get")
			get := invoke("acme-b", "capsule", "get", got.Capsule, "--out", out)
			c, err := capsule.Load(out)
			if get.code != 0 || err != nil || c.Manifest.Lane.Model != "winner" || c.Manifest.Lane.Harness != "good-agent" {
				t.Fatalf("winning lane was not sealed: %+v %v", get, err)
			}
			diff, _ := os.ReadFile(filepath.Join(out, capsule.MemberDiff))
			if strings.Contains(string(diff), "leaked") {
				t.Fatal("fallback inherited the failed checkout")
			}
			env["CHIMERA_STORE_ENDPOINT"] = "file://" + b
			env["CHIMERA_FORGE_DIR"] = repo
			env["BOAT_API_KEY"] = "ambient-placeholder"
			if invoke("acme-a", "version").code != 2 {
				t.Fatal("profile borrowed ambient Boat credentials")
			}
			env["CHIMERA_PROFILE_ACME_A_BOAT_API_KEY"] = "scoped-placeholder"
			aCfg, err := config.Load(config.Options{File: cfg, Profile: "acme-a"}, func(k string) string { return env[k] })
			if err != nil || aCfg.Active.Sandbox.Environment != "acme-a" || strings.Join(aCfg.Active.Sandbox.Creds, ",") != "notes" ||
				!slices.Contains(aCfg.BoatEnv, "BOAT_API_KEY=scoped-placeholder") {
				t.Fatal("profile environment or credential binding failed")
			}
			if invoke("acme-a", "capsule", "verify", got.Capsule).code == 0 ||
				invoke("acme-a", "land", "status", "--target", "main", "--repo", "example").code == 0 ||
				invoke("acme-b", "land", "status", "--target", "main", "--repo", "example").code != 0 {
				t.Fatal("profile store or forge isolation failed")
			}
			srv := testServer(t, repo, cfg, env, nil)
			if r := call(t, "POST", srv.URL+"/v1/capsule/verify", `{"profile":"acme-b","args":["`+got.Capsule+`"]}`, nil); r.status != 200 {
				t.Fatalf("HTTP profile: %+v", r)
			}
			for _, name := range []string{"unknown", "acme-incomplete", ""} {
				if invoke(name, "version").code != 2 {
					t.Fatal("invalid profile accepted")
				}
			}
			if r := invoke("acme-b", "run", "--intent", "folio", "--lane-json", `{"harness":"good-agent","sandbox":{"environment":"acme-a"}}`); r.code != 2 {
				t.Fatalf("cross-profile sandbox accepted: %+v", r)
			}
		})
	}
}
