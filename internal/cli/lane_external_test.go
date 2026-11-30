package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/objstore"
	"chimera/pkg/secretscan"
)

const externalLane = `{"harness":"good-agent","model_family":"openai","verifier":{"runner":"external","cross_family":true,"model_family":"google","model":"gemini-4-carbon"}}`

func TestM4_4_ExternalHandoffWithProfileMatchingRepoOwner(t *testing.T) {
	repo, baseConfig, env := laneFixture(t)
	baseYAML, err := os.ReadFile(baseConfig)
	if err != nil {
		t.Fatal(err)
	}
	// The production-shaped config path is rooted in a temporary home. The
	// profile is also a repo owner, so config derives a tenant term for it.
	const profile = "sample-team"
	store := filepath.Join(t.TempDir(), "capsules")
	deny := filepath.Join(t.TempDir(), "denylist")
	yaml := string(baseYAML) + fmt.Sprintf(`
tenant:
  denylist_file: '%[1]s'
profiles:
  %[2]s:
    object_store: {endpoint: 'file://%[3]s'}
    forge: {kind: git, dir: '%[4]s', repo: '%[5]s/widget'}
    sandbox: {runner: local}
    lane: good
  sample-lab:
    object_store: {endpoint: 'file://%[3]s-lab'}
    forge: {kind: git, dir: '%[4]s', repo: 'example-labs/gadget'}
    sandbox: {runner: local}
    lane: good
`, deny, profile, store, repo, profile)
	saveConfig := func(name, contents string) string {
		t.Helper()
		home := t.TempDir()
		path := filepath.Join(".config", "chimera", name)
		writeFiles(t, home, map[string]string{path: contents})
		return filepath.Join(home, path)
	}
	cfg := saveConfig("chimera.yaml", yaml)
	writeFiles(t, filepath.Dir(deny), map[string]string{"denylist": "# empty\n"})
	runLane := func(cfgPath, brief string, env map[string]string) result {
		t.Helper()
		return run(t, repo, env, "lane", "--lane-json", externalLane, "--intent", fxIntent,
			"--config", cfgPath, "--profile", profile, "--brief", brief, "--json")
	}

	const brief = "Fix the greeting for independent review."
	ownBrief := brief + " Review " + profile + "/widget."
	r := runLane(cfg, ownBrief, env)
	var handoff struct {
		Schema  string `json:"schema"`
		Capsule string `json:"capsule"`
		Brief   string `json:"brief"`
		Command string `json:"settle_command"`
	}
	if r.code != ExitPending || json.Unmarshal([]byte(r.stdout), &handoff) != nil ||
		handoff.Schema != "chimera.lane.handoff/v1" || handoff.Brief != ownBrief {
		t.Fatalf("expected a pending handoff, got exit %d: %s", r.code, r.stderr)
	}
	addr, err := capsule.ParseAddress(handoff.Capsule)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := capsule.Get(context.Background(), objstore.NewDir(store), addr); err != nil {
		t.Fatal(err)
	}
	if want := "chimera lane settle --capsule " + string(addr) + " --verdicts verdicts.json --json --config '" + cfg + "' --profile '" + profile + "'"; handoff.Command != want {
		t.Fatal("settle command did not preserve the address and routing flags")
	}

	checkRefusal := func(t *testing.T, got result, hidden, detail string) {
		t.Helper()
		if got.code != ExitError || !strings.Contains(got.stderr, detail) ||
			strings.Contains(got.stderr+got.stdout, hidden) || strings.Contains(got.stdout, `"settle_command":`) {
			t.Fatalf("expected a safe refusal (%s), got exit %d", detail, got.code)
		}
	}
	t.Run("credential in config path", func(t *testing.T) {
		token := "gh" + "p_" + strings.Repeat("a1", 20)
		checkRefusal(t, runLane(saveConfig(token+".yaml", yaml), brief, env), token, "secret gate refused the settle command")
	})
	t.Run("credential in brief", func(t *testing.T) {
		token := "gh" + "p_" + strings.Repeat("b2", 20)
		checkRefusal(t, runLane(cfg, brief+" "+token, env), token, "secret gate")
	})
	t.Run("tenant term in brief", func(t *testing.T) {
		checkRefusal(t, runLane(cfg, brief+" sample-lab", env), "sample-lab", "secret gate refused the brief")
	})
	t.Run("selector also belongs to an unselected profile", func(t *testing.T) {
		shared := strings.Replace(yaml, "example-labs/gadget", profile+"/gadget", 1)
		r := runLane(saveConfig("chimera.yaml", shared), brief, env)
		checkRefusal(t, r, profile, "secret gate refused the settle command")
		if !strings.Contains(r.stdout, secretscan.RuleTenantTerm) {
			t.Fatal("handoff should report the foreign tenant term")
		}
	})
	t.Run("configured secret equals profile", func(t *testing.T) {
		checkRefusal(t, runLane(cfg, brief, map[string]string{"CHIMERA_FORGE_TOKEN": profile}), profile, "secret gate refused the settle command")
	})
	t.Run("explicit denylist equals profile", func(t *testing.T) {
		writeFiles(t, filepath.Dir(deny), map[string]string{"denylist": strings.ToUpper(profile) + "\n"})
		checkRefusal(t, runLane(cfg, brief, env), profile, "secret gate refused the settle command")
	})
}

func TestM4_4_ExternalVerifierHandoffAndSettle(t *testing.T) {
	repo, cfg, env := laneFixture(t)
	head := gitOut(t, repo, "rev-parse", "HEAD")
	baseTree := gitOut(t, repo, "rev-parse", "HEAD^{tree}")
	brief := "Fix the greeting for independent review."
	runLane := func(spec string, extra ...string) result {
		return run(t, repo, env, append([]string{"lane", "--lane-json", spec, "--intent", fxIntent, "--brief", brief, "--config", cfg}, extra...)...)
	}
	for _, spec := range []string{
		strings.Replace(externalLane, `"google"`, `" OPENAI "`, 1),
		strings.Replace(externalLane, `"cross_family":true`, `"cross_family":false`, 1),
	} {
		if r := runLane(spec, "--json"); r.code != ExitUsage || !strings.Contains(r.stderr, "external verifier requires cross_family") {
			t.Fatalf("invalid family accepted: %+v", r)
		}
	}
	storeRoot := strings.TrimPrefix(readStoreEndpoint(t, cfg), "file://")
	store := objstore.NewDir(storeRoot)
	ctx := context.Background()
	if all, err := capsule.List(ctx, store); err != nil || len(all) != 0 {
		t.Fatalf("invalid verifier produced capsules: %v %v", all, err)
	}

	// Test the harness alias through the HTTP run route too. Exit 3 is 202.
	srv := testServer(t, repo, cfg, env, nil)
	alias := strings.Replace(externalLane, `"runner":"external"`, `"harness":"external"`, 1)
	httpPending := call(t, "POST", srv.URL+"/v1/lane", string(encode(map[string]any{
		"flags": map[string]any{"intent": fxIntent, "lane-json": alias},
	})), nil)
	if httpPending.status != 202 || httpPending.exit != "3" || schemaOf(t, httpPending.body) != "chimera.lane.handoff/v1" {
		t.Fatalf("HTTP handoff: %+v", httpPending)
	}
	r := runLane(externalLane, "--apply") // pending must not apply, even without --json
	var h struct {
		Status   string                 `json:"status"`
		Capsule  capsule.Address        `json:"capsule"`
		BaseSHA  string                 `json:"base_sha"`
		HeadTree string                 `json:"head_tree"`
		Verifier capsule.VerifierConfig `json:"verifier"`
		Brief    string                 `json:"brief"`
		Command  string                 `json:"settle_command"`
	}
	if r.code != ExitPending || strings.Count(r.stdout, "\n") != 1 || json.Unmarshal([]byte(r.stdout), &h) != nil ||
		h.Status != "pending_external_verifier" || h.Capsule == "" || h.BaseSHA != head || h.HeadTree == baseTree || h.HeadTree == "" ||
		h.Verifier.ModelFamily != "google" || !h.Verifier.CrossFamily || h.Brief != brief ||
		h.Command != "chimera lane settle --capsule "+string(h.Capsule)+" --verdicts verdicts.json --json --config '"+cfg+"'" {
		t.Fatalf("handoff: %+v", r)
	}
	if gitOut(t, repo, "rev-parse", "HEAD") != head || gitOut(t, repo, "status", "--porcelain") != "" ||
		strings.Contains(gitOut(t, repo, "worktree", "list"), "\n") {
		t.Fatal("pending lane mutated the repository or leaked its worktree")
	}
	p, err := capsule.Get(ctx, store, h.Capsule)
	if err != nil {
		t.Fatal(err)
	}
	oldRows, err := p.Verdicts()
	if err != nil || len(oldRows) != 0 || !slices.Contains(p.Manifest.Tags, "verifier:pending_external") ||
		!bytes.Contains(p.Members[capsule.MemberDiff], []byte("+echo hello")) ||
		!bytes.Contains(p.Members["proof/harness.log"], []byte("fixed")) || len(p.Members[capsule.MemberTranscript]) == 0 {
		t.Fatalf("pending capsule missing builder evidence: %v", err)
	}
	if m, ok := p.Metrics(); !ok || m.Usage == nil || m.Usage.InputTokens != 2000000 {
		t.Fatal("missing usage")
	}

	// Settlement does not need the builder checkout: only the store and ledger.
	coordinator := t.TempDir()
	reportPath := filepath.Join(coordinator, "verdicts.json")
	settle := func(addr capsule.Address, rows string, override ...string) result {
		t.Helper()
		bound, base := addr, h.BaseSHA
		if len(override) != 0 {
			bound, base = capsule.Address(override[0]), override[1]
		}
		writeFiles(t, coordinator, map[string]string{"verdicts.json": `{"capsule":"` + string(bound) + `","base_sha":"` + base + `","verdicts":` + rows + `}`})
		return run(t, coordinator, env, "lane", "settle", "--capsule", string(addr), "--verdicts", reportPath, "--config", cfg, "--json")
	}
	httpSettle := func(addr capsule.Address) reply {
		t.Helper()
		return call(t, "POST", srv.URL+"/v1/lane/settle", string(encode(map[string]any{
			"flags": map[string]string{"capsule": string(addr), "verdicts": reportPath},
		})), nil)
	}

	pass := `[{"id":"[M4-4]","criterion":"greeting matches","pass":true,"evidence":"Executed sh greet.sh; stdout: hello"}]`
	fail := strings.Replace(pass, `"pass":true`, `"pass":false`, 1)
	fail = strings.Replace(fail, "stdout: hello", "stdout: helo", 1)
	for _, tc := range []struct {
		rows string
		code int
		http int
		exit string
	}{
		{pass, ExitOK, 200, "0"}, {fail, ExitError, 422, "1"},
	} {
		got := settle(h.Capsule, tc.rows)
		var done lane.Settlement
		if got.code != tc.code || schemaOf(t, got.stdout) != "chimera.lane.settle/v1" ||
			json.Unmarshal([]byte(got.stdout), &done) != nil || done.Pass != (tc.code == ExitOK) ||
			done.Parent != h.Capsule || done.Capsule == h.Capsule || done.HeadTree != h.HeadTree || done.BaseSHA != head {
			t.Fatalf("settlement: %+v", got)
		}
		http := httpSettle(h.Capsule)
		if http.status != tc.http || http.exit != tc.exit || http.body != got.stdout {
			t.Fatalf("HTTP parity: %+v", http)
		}
		child, err := capsule.Get(ctx, store, done.Capsule)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := child.Verdicts()
		if err != nil || len(rows) != 1 || rows[0].Pass != done.Pass ||
			slices.Contains(child.Manifest.Tags, "verifier:pending_external") || !slices.Contains(child.Manifest.Tags, "verifier:settled_external") ||
			!bytes.Equal(p.Members[capsule.MemberDiff], child.Members[capsule.MemberDiff]) ||
			!bytes.Contains(child.Members["proof/external-verdict.json"], []byte(h.Capsule)) {
			t.Fatalf("settled capsule did not preserve builder evidence and verdicts: %v", err)
		}
		dump := run(t, repo, env, "ledger", "dump", "--config", cfg)
		if dump.code != ExitOK || !strings.Contains(dump.stdout, string(done.Capsule)) || !strings.Contains(dump.stdout, "greeting matches") {
			t.Fatal("settlement not indexed")
		}
		if notPending := settle(done.Capsule, pass); notPending.code != ExitError || !strings.Contains(notPending.stderr, "not pending") {
			t.Fatalf("settled capsule accepted as pending: %+v", notPending)
		}
	}
	after, err := capsule.Get(ctx, store, h.Capsule)
	if err != nil || !bytes.Equal(after.Raw, p.Raw) || !bytes.Equal(after.Members[capsule.MemberVerdicts], p.Members[capsule.MemberVerdicts]) {
		t.Fatal("settlement mutated pending parent")
	}

	missing := capsule.Address("sha256:" + shaOf("missing"))
	for _, got := range []result{
		settle(h.Capsule, pass, string(missing), head),
		settle(h.Capsule, pass, string(h.Capsule), strings.Repeat("f", 40)),
		settle(h.Capsule, "[]"),
		settle(h.Capsule, strings.Replace(pass, `"pass":true,`, "", 1)),
		settle(h.Capsule, strings.Replace(pass, "Executed sh greet.sh; stdout: hello", " ", 1)),
		settle(missing, pass),
	} {
		if got.code != ExitError || schemaOf(t, got.stdout) != "chimera.error/v1" {
			t.Fatalf("invalid settlement not rejected: %+v", got)
		}
	}
	// Generate a secret-shaped fixture rather than check in a token literal.
	token := "gh" + "p_" + strings.Repeat("a1", 20)
	escaped := strings.Replace(pass, "Executed sh greet.sh; stdout: hello", `\u0067`+token[1:], 1)
	blocked := settle(h.Capsule, escaped)
	if blocked.code != ExitError || !strings.Contains(blocked.stderr, "secret gate") ||
		strings.Contains(blocked.stderr+blocked.stdout, token[1:]) {
		t.Fatal("secret gate did not safely refuse escaped evidence")
	}
	if http := httpSettle(h.Capsule); http.status != 422 || http.body != blocked.stdout {
		t.Fatalf("HTTP secret refusal differs: %+v", http)
	}

	diffPath := filepath.Join(storeRoot, h.Capsule.Key(capsule.MemberDiff))
	if err := os.Chmod(diffPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(diffPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tampered := settle(h.Capsule, pass); tampered.code != ExitError || !strings.Contains(tampered.stderr, "cannot fetch or verify") {
		t.Fatalf("tampered capsule accepted: %+v", tampered)
	}
	if all, err := capsule.List(ctx, store); err != nil || len(all) != 4 { // two parents, two distinct settlements
		t.Fatalf("invalid or repeated settlement changed object count: %v %v", all, err)
	}
}
