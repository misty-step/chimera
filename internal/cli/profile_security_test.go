package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/objstore"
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

func TestM4_2_RuntimeGateIsolatesOtherProfiles(t *testing.T) {
	const (
		profileA = "sample-team"
		repoA    = "sample-team/widget"
		profileB = "sample-lab"
		ownerB   = "example-labs"
		repoB    = "example-labs/gadget"
	)
	repo, baseConfig, _ := laneFixture(t)
	base, err := os.ReadFile(baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	writeFiles(t, state, map[string]string{"denylist": "# initially empty\n"})
	cfg := writeConfig(t, string(base)+fmt.Sprintf(`
tenant:
  denylist_file: '%[1]s/denylist'
profiles:
  %[3]s:
    object_store: {endpoint: 'file://%[1]s/a'}
    forge: {kind: git, dir: '%[2]s', repo: '%[4]s'}
    sandbox: {runner: local}
    lane: good
  %[5]s:
    object_store: {endpoint: 'file://%[1]s/b'}
    forge: {kind: git, dir: '%[2]s', repo: '%[6]s'}
    sandbox: {runner: local}
    lane: good
`, state, repo, profileA, repoA, profileB, repoB))

	invoke := func(profile string, env map[string]string, args ...string) result {
		t.Helper()
		global := []string{"--config", cfg, "--json"}
		if profile != "" {
			global = append(global, "--profile", profile)
		}
		return run(t, repo, env, append(global, args...)...)
	}
	laneRun := func(profile string, env map[string]string, prompt, brief, target string) result {
		t.Helper()
		spec, err := json.Marshal(capsule.LaneConfig{Harness: "good-agent", Model: "example-model", Prompt: prompt})
		if err != nil {
			t.Fatal(err)
		}
		return invoke(profile, env, "run", "--intent", fxIntent, "--lane-json", string(spec), "--brief", brief, "--repo", target)
	}
	assertRefused := func(t *testing.T, r result, value, rule string) {
		t.Helper()
		if r.code != ExitError || !strings.Contains(r.stdout, rule) || strings.Contains(strings.ToLower(r.stdout+r.stderr), strings.ToLower(value)) {
			t.Fatalf("expected a safe %s refusal (exit %d)", rule, r.code)
		}
	}
	for _, tc := range []struct {
		profile, target, store string
		foreign                []string
	}{
		{profileA, repoA, "a", []string{profileB, ownerB, repoB}},
		{profileB, repoB, "b", []string{profileA, repoA}},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			own := tc.profile + " and " + tc.target
			r := laneRun(tc.profile, nil, "Review "+own, "Triage "+own, tc.target)
			var got runResult
			if r.code != ExitOK || json.Unmarshal([]byte(r.stdout), &got) != nil ||
				!got.Pass || got.Repo != tc.target || got.Lane.Prompt != "Review "+own || got.Capsule == "" {
				t.Fatalf("own profile identity did not pass the runtime gate (exit %d)", r.code)
			}
			push := func(value string, env map[string]string) result {
				t.Helper()
				dir := t.TempDir()
				writeFiles(t, dir, map[string]string{"proof/notes.txt": value + "\n"})
				checkpoint, err := capsule.NewCheckpoint(time.Now())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := capsule.Pack(dir, capsule.Meta{Intent: fxIntent, Checkpoint: checkpoint, Repo: tc.target}); err != nil {
					t.Fatal(err)
				}
				return invoke(tc.profile, env, "capsule", "push", dir)
			}
			for _, term := range tc.foreign {
				assertRefused(t, laneRun(tc.profile, nil, term, "Review", tc.target), term, secretscan.RuleTenantTerm)
				assertRefused(t, laneRun(tc.profile, nil, "Review", term, tc.target), term, secretscan.RuleTenantTerm)
				assertRefused(t, laneRun(tc.profile, nil, "Review", "Review", term), term, secretscan.RuleTenantTerm)
				assertRefused(t, push(term, nil), term, secretscan.RuleTenantTerm)
			}

			env := map[string]string{"CHIMERA_FORGE_TOKEN": tc.profile}
			assertRefused(t, laneRun(tc.profile, env, tc.profile, "Review", tc.target), tc.profile, secretscan.RuleConfiguredSecret)
			assertRefused(t, push(tc.profile, env), tc.profile, secretscan.RuleConfiguredSecret)
			writeFiles(t, state, map[string]string{"denylist": strings.ToUpper(tc.profile) + "\n"})
			assertRefused(t, laneRun(tc.profile, nil, "Review", tc.profile, tc.target), tc.profile, secretscan.RuleDenylistTerm)
			assertRefused(t, push(tc.profile, nil), tc.profile, secretscan.RuleDenylistTerm)
			writeFiles(t, state, map[string]string{"denylist": "# reset\n"})

			all, err := capsule.List(context.Background(), objstore.NewDir(filepath.Join(state, tc.store)))
			if err != nil || len(all) != 1 || string(all[0]) != got.Capsule {
				t.Fatal("only the successful run should have stored a Capsule")
			}
		})
	}

	// Auditing under a profile still screens both its own and other identities.
	for _, profile := range []string{"", profileA, profileB} {
		for _, term := range []string{profileA, repoA, profileB, ownerB, repoB} {
			writeFiles(t, repo, map[string]string{"probe.txt": term + "\n"})
			assertRefused(t, invoke(profile, nil, "lint", "tenant-leak", "probe.txt"), term, secretscan.RuleTenantTerm)
		}
	}
}

func TestM4_2_RuntimeGateExcludesOnlyActiveBucketSource(t *testing.T) {
	const (
		active      = "sample-team"
		bucket      = "acme-local-capsules"
		otherBucket = "acme-other-capsules"
		harnessLog  = "proof/harness.log"
	)
	instructions := "Trace storage uses " + bucket + ".\n"
	repo := fixtureRepo(t, map[string]string{
		"AGENTS.md": instructions, "PRODUCT.md": "# product\n", "DESIGN.md": "# design\n",
	})
	state := t.TempDir()
	writeFiles(t, state, map[string]string{"denylist": "# initially empty\n"})
	fake, storeEnv := loopback(t)
	endpoint := storeEnv["CHIMERA_STORE_ENDPOINT"]
	u, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf(`
store: {endpoint: 'file://%[1]s/default'}
ledger: {path: '%[1]s/ledger.db'}
tenant: {denylist_file: '%[1]s/denylist'}
harnesses:
  probe: {command: [cat, AGENTS.md]}
verifiers:
  default: {command: [true]}
lanes:
  probe: {harness: probe, model: example-model}
profiles:
  %[3]s:
    object_store: {endpoint: '%[4]s', bucket: '%[5]s'}
    forge: {kind: git, dir: '%[2]s'}
    sandbox: {runner: local}
    lane: probe
  sample-lab:
    object_store: {endpoint: 'file://%[1]s/other', bucket: '%[6]s'}
    forge: {kind: git, dir: '%[2]s'}
    sandbox: {runner: local}
    lane: probe
`, state, repo, active, endpoint, bucket, otherBucket)
	cfg := writeConfig(t, base)
	sharedCfg := writeConfig(t, strings.Replace(base, otherBucket, bucket, 1))
	invoke := func(cfg, profile string, extraEnv map[string]string, args ...string) result {
		t.Helper()
		global := []string{"--config", cfg, "--json"}
		if profile != "" {
			global = append(global, "--profile", profile)
		}
		env := map[string]string{
			"CHIMERA_PROFILE_SAMPLE_TEAM_S3_ACCESS_KEY_ID":     storeEnv["CHIMERA_S3_ACCESS_KEY_ID"],
			"CHIMERA_PROFILE_SAMPLE_TEAM_S3_SECRET_ACCESS_KEY": storeEnv["CHIMERA_S3_SECRET_ACCESS_KEY"],
		}
		for k, v := range extraEnv {
			env[k] = v
		}
		return run(t, repo, env, append(global, args...)...)
	}

	for _, tc := range []struct{ name, brief string }{
		{"bucket in harness output", "Read the tracked instructions"},
		{"bucket in brief and harness output", instructions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := invoke(cfg, active, nil, "run", "--intent", "folio", "--brief", tc.brief)
			var got runResult
			if r.code != ExitOK || json.Unmarshal([]byte(r.stdout), &got) != nil || !got.Pass || got.Capsule == "" {
				t.Fatalf("run with the active bucket did not store a passing Capsule (exit %d): %s", r.code, r.stderr)
			}
			out := filepath.Join(t.TempDir(), "capsule")
			if r := invoke(cfg, active, nil, "capsule", "get", got.Capsule, "--out", out); r.code != ExitOK {
				t.Fatalf("readback of stored Capsule failed (exit %d)", r.code)
			}
			log, err := os.ReadFile(filepath.Join(out, harnessLog))
			if err != nil || string(log) != instructions {
				t.Fatal("stored harness log does not contain the original instructions")
			}
		})
	}

	for _, tc := range []struct {
		name, config, profile, term, rule string
		env                               map[string]string
	}{
		{name: "active host", config: cfg, profile: active, term: u.Hostname(), rule: secretscan.RuleTenantTerm},
		{name: "other bucket", config: cfg, profile: active, term: otherBucket, rule: secretscan.RuleTenantTerm},
		{name: "shared bucket", config: sharedCfg, profile: active, term: bucket, rule: secretscan.RuleTenantTerm},
		{name: "no active profile", config: cfg, term: bucket, rule: secretscan.RuleTenantTerm},
		{name: "bucket is also a secret", config: cfg, profile: active, term: bucket, rule: secretscan.RuleConfiguredSecret,
			env: map[string]string{"CHIMERA_PROFILE_SAMPLE_LAB_FORGE_TOKEN": bucket}},
		{name: "bucket is also denylisted", config: cfg, profile: active, term: bucket, rule: secretscan.RuleDenylistTerm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rule == secretscan.RuleDenylistTerm {
				writeFiles(t, state, map[string]string{"denylist": strings.ToUpper(bucket) + "\n"})
				t.Cleanup(func() { writeFiles(t, state, map[string]string{"denylist": "# reset\n"}) })
			}
			dir := t.TempDir()
			writeFiles(t, dir, map[string]string{harnessLog: tc.term + "\n"})
			checkpoint, err := capsule.NewCheckpoint(time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := capsule.Pack(dir, capsule.Meta{Intent: fxIntent, Checkpoint: checkpoint}); err != nil {
				t.Fatal(err)
			}
			requests := fake.Requests()
			r := invoke(tc.config, tc.profile, tc.env, "capsule", "push", dir)
			if r.code != ExitError || !strings.Contains(r.stdout, `"rule":"`+tc.rule+`"`) ||
				!strings.Contains(r.stdout, `"path":"`+harnessLog+`"`) ||
				strings.Contains(strings.ToLower(r.stdout+r.stderr), strings.ToLower(tc.term)) {
				t.Fatalf("expected a safe %s refusal on the harness log (exit %d)", tc.rule, r.code)
			}
			if fake.Requests() != requests {
				t.Fatal("a refused capsule reached the object store")
			}
		})
	}

	t.Run("lint audits the active bucket", func(t *testing.T) {
		r := invoke(cfg, active, nil, "lint", "tenant-leak", "AGENTS.md")
		if r.code != ExitError || !strings.Contains(r.stdout, `"rule":"`+secretscan.RuleTenantTerm+`"`) ||
			!strings.Contains(r.stdout, `"path":"AGENTS.md"`) || strings.Contains(r.stdout+r.stderr, bucket) {
			t.Fatalf("lint did not screen the active bucket without echoing it (exit %d)", r.code)
		}
	})
}
