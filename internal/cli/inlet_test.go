package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera/pkg/inlet"
)

// inletFixture is a repository with a Folio, a directory store, and an inlet
// block whose owner is owner@example.com. It returns an edge token that
// proves that owner, signed by the key in the configured JWKS file.
func inletFixture(t *testing.T) (repo, cfg, ownerToken string) {
	t.Helper()
	repo = fixtureRepo(t, map[string]string{"PRODUCT.md": "# product\nthe page has one accent color\n", "DESIGN.md": "# design\n## 2.2 Tokens\none accent\n", "index.html": "<!doctype html>\n"})
	state := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks := filepath.Join(state, "jwks.json")
	writeFiles(t, state, map[string]string{"jwks.json": `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"edge-1","alg":"EdDSA","use":"sig","x":"` + enc(pub) + `"}]}`})
	cfg = writeConfig(t, `tenant:
  owner_emails: [owner@example.com]
store:
  endpoint: file://`+filepath.Join(state, "store")+`
forge:
  kind: git
land:
  target: main
inlet:
  repo: acme/widget
  issuer: https://id.example.com
  audience: chimera-inlet
  jwks_file: `+jwks+`
  triage_per_minute: 100
  classifier:
    command: ["sh", "-c", "cat > /dev/null; printf '{\"kind\":\"violation\",\"clause\":\"DESIGN.md 2.2\",\"summary\":\"one accent only\"}'"]
    timeout: 20s
`)
	now := time.Now()
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": "edge-1"})
	claims, _ := json.Marshal(map[string]any{"iss": "https://id.example.com", "aud": "chimera-inlet", "sub": "user-1", "email": "owner@example.com",
		"email_verified": true, "iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix()})
	signed := enc(header) + "." + enc(claims)
	return repo, cfg, signed + "." + enc(ed25519.Sign(priv, []byte(signed)))
}

// The Inlet had one door, an HTTP endpoint no binary served, and an inbox
// nothing could read. Now the same handler is reachable from the command
// line and from 'chimera serve', and the inbox is a command.
func TestM3_1_InletNitAndInboxFromTheCommandLineAndOverHTTP(t *testing.T) {
	repo, cfg, token := inletFixture(t)
	c := func(env map[string]string, args ...string) result {
		return run(t, repo, env, append(args, "--config", cfg)...)
	}

	// Nothing has been said yet.
	empty := c(nil, "inlet", "inbox", "--json")
	if res := decodeJSON[inboxResult](t, empty); empty.code != ExitOK || res.Schema != "chimera.inlet.inbox/v1" || res.Repo != "acme/widget" || res.Total != 0 || len(res.Entries) != 0 {
		t.Fatalf("%+v", empty)
	}
	if h := c(nil, "inlet", "inbox"); h.code != ExitOK || h.stdout != "" || h.stderr != "inlet inbox: empty\n" {
		t.Fatalf("%+v", h)
	}

	// Without an owner's token the nit is triaged: one append, no classifier.
	r := c(nil, "inlet", "nit", "--text", "the save button is hard to find", "--url", "https://app.example.com/settings", "--selector", "#save", "--json")
	if res := decodeJSON[inlet.Response](t, r); r.code != ExitOK || res.Schema != inlet.Schema || res.Status != inlet.StatusTriage || res.Intent != "" {
		t.Fatalf("%+v", r)
	}
	// A token that does not verify is no token at all, and the answer is the same.
	forged := c(map[string]string{"CHIMERA_INLET_TOKEN": token[:len(token)-4] + "AAAA"}, "inlet", "nit", "--text", "second thought")
	if forged.code != ExitOK || forged.stdout != "STATUS  triage\n" || forged.stderr != "inlet nit: triage\n" {
		t.Fatalf("%+v", forged)
	}

	// An owner's nit is classified; a Folio violation becomes a task Intent.
	owned := c(map[string]string{"CHIMERA_INLET_TOKEN": token}, "inlet", "nit", "--text", "the header uses two accent colors", "--url", "https://app.example.com/", "--json")
	task := decodeJSON[inlet.Response](t, owned)
	if owned.code != ExitOK || task.Status != inlet.StatusTask || !strings.HasPrefix(task.Intent, "task:") || len(task.Intent) != 69 || task.Clause != "DESIGN.md 2.2" {
		t.Fatalf("%+v", owned)
	}
	assertNoTerm(t, owned, token)

	// The inbox holds what was triaged, newest first, bodies as received.
	ir := c(nil, "inlet", "inbox", "--json")
	inbox := decodeJSON[inboxResult](t, ir)
	if inbox.Total != 2 || len(inbox.Entries) != 2 || inbox.Entries[0].Owner || inbox.Entries[0].ReceivedAt == "" || !strings.HasPrefix(inbox.Entries[0].Key, "inlet/acme/widget/triage/") {
		t.Fatalf("%+v", ir)
	}
	var newest, oldest inlet.Nit
	if json.Unmarshal(inbox.Entries[0].Nit, &newest) != nil || json.Unmarshal(inbox.Entries[1].Nit, &oldest) != nil ||
		newest.Text != "second thought" || oldest.Text != "the save button is hard to find" || oldest.Selector != "#save" || oldest.URL != "https://app.example.com/settings" {
		t.Fatalf("%+v", ir)
	}
	if one := decodeJSON[inboxResult](t, c(nil, "inlet", "inbox", "--limit", "1", "--json")); one.Total != 2 || len(one.Entries) != 1 {
		t.Fatalf("%+v", one)
	}
	today := time.Now().UTC().Format("2006-01-02")
	if day := decodeJSON[inboxResult](t, c(nil, "inlet", "inbox", "--day", today, "--json")); day.Total < 1 || day.Day != today {
		t.Fatalf("%+v", day)
	}
	if none := decodeJSON[inboxResult](t, c(nil, "inlet", "inbox", "--day", "2001-01-01", "--json")); none.Total != 0 {
		t.Fatalf("%+v", none)
	}
	h := c(nil, "inlet", "inbox")
	if h.code != ExitOK || !strings.HasPrefix(h.stdout, "RECEIVED") || !strings.Contains(h.stdout, "anyone  —") || !strings.Contains(h.stdout, "second thought") {
		t.Fatalf("%+v", h)
	}
	noEscapes(t, h)

	// Over HTTP: 'chimera serve' mounts the same handler at POST /v1/inlet/nit,
	// and the inbox is an endpoint like every other read.
	srv := testServer(t, repo, cfg, nil, func(s *apiServer) {
		inv := s.inv
		ctxCmd := &ctx{Context: context.Background(), inv: inv, flags: map[string]string{"config": cfg}}
		loaded, err := ctxCmd.loadConfig()
		if err != nil || !inletConfigured(loaded) {
			t.Fatalf("config: %v", err)
		}
		handler, err := ctxCmd.openInlet(loaded)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(handler.Close)
		s.inlet = handler
	})
	posted := call(t, "POST", srv.URL+"/v1/inlet/nit", `{"schema":"chimera.nit/v1","text":"posted by an agent","url":"https://app.example.com/"}`, nil)
	if posted.status != http.StatusAccepted || !strings.Contains(posted.body, `"status":"triage"`) {
		t.Fatalf("%+v", posted)
	}
	byOwner := call(t, "POST", srv.URL+"/v1/inlet/nit", `{"schema":"chimera.nit/v1","text":"the footer uses a third accent","url":"https://app.example.com/"}`, map[string]string{"Authorization": "Bearer " + token})
	if byOwner.status != http.StatusCreated || !strings.Contains(byOwner.body, `"status":"task"`) || !strings.Contains(byOwner.body, `"intent":"task:`) {
		t.Fatalf("%+v", byOwner)
	}
	viaHTTP := call(t, "GET", srv.URL+"/v1/inlet/inbox?limit=1", "", nil)
	viaCLI := c(nil, "inlet", "inbox", "--limit", "1", "--json")
	if viaHTTP.status != 200 || viaHTTP.body != viaCLI.stdout || !strings.Contains(viaHTTP.body, "posted by an agent") || !strings.Contains(viaHTTP.body, `"total":3`) {
		t.Fatalf("http %+v\ncli %+v", viaHTTP, viaCLI)
	}
	if hz := call(t, "GET", srv.URL+"/healthz", "", nil); !strings.Contains(hz.body, `"inlet":true`) {
		t.Fatalf("%+v", hz)
	}

	// Usage errors attempt nothing.
	for _, args := range [][]string{{"inlet", "nit"}, {"inlet", "nit", "--text", "  "}, {"inlet", "nit", "extra", "--text", "x"}, {"inlet", "inbox", "--day", "yesterday"},
		{"inlet", "inbox", "--limit", "0"}, {"inlet"}, {"inlet", "flush"}} {
		if r := c(nil, args...); r.code != ExitUsage || r.stdout != "" {
			t.Errorf("%v: %+v", args, r)
		}
	}
	// A nit that is too long is refused as malformed, for an owner.
	long := c(map[string]string{"CHIMERA_INLET_TOKEN": token}, "inlet", "nit", "--text", strings.Repeat("x", inlet.MaxText+1), "--json")
	if res := decodeJSON[inlet.Response](t, long); long.code != ExitUsage || res.Status != inlet.StatusInvalid {
		t.Fatalf("%.300v", long)
	}
}

// An inlet that could not tell an owner from anyone else must not start:
// not as a command, and not inside the server.
func TestM3_1_AnUnconfiguredInletRefusesToStart(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	r := run(t, repo, nil, "inlet", "nit", "--text", "hello", "--config", cfg)
	if r.code != ExitUsage || r.stderr != "chimera: inlet nit: inlet: inlet.repo: not configured; nothing was attempted\n" {
		t.Fatalf("%+v", r)
	}
	// The inbox needs only a store and a repository name.
	if r := run(t, repo, nil, "inlet", "inbox", "--config", cfg); r.code != ExitUsage || !strings.Contains(r.stderr, "--repo: repository name not configured") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, repo, nil, "inlet", "inbox", "--repo", "acme/widget", "--config", cfg); r.code != ExitOK || r.stderr != "inlet inbox: empty\n" {
		t.Fatalf("%+v", r)
	}
	// Half an inlet block: serve refuses to start rather than serve an inlet
	// with no way to verify an owner.
	half := writeConfig(t, "inlet:\n  repo: acme/widget\n  issuer: https://id.example.com\n")
	s := run(t, repo, nil, "serve", "--addr", "127.0.0.1:0", "--config", half)
	if s.code != ExitUsage || !strings.Contains(s.stderr, "serve: inlet: inlet.audience: not configured") {
		t.Fatalf("%+v", s)
	}
	// Half of one with no verifier at all — the repo, its origins, its
	// branch — is still half of one, not an absent block.
	for _, body := range []string{
		"inlet:\n  repo: acme/widget\n  allowed_origins: [\"https://app.example.com\"]\n  folio_branch: chimera/folio\n  token_cookie: edge\n",
		"inlet:\n  repo: acme/widget\n",
		"inlet:\n  daily_cap: 5\n",
	} {
		// Bounded: a server that wrongly starts is stopped and fails the
		// test instead of holding it open.
		bounded, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var out, errb bytes.Buffer
		code := Run(bounded, Invocation{Args: []string{"serve", "--addr", "127.0.0.1:0", "--config", writeConfig(t, body)}, Dir: repo,
			Stdout: &out, Stderr: &errb, Env: func(k string) string { return map[string]string{"HOME": t.TempDir()}[k] }})
		cancel()
		s := result{code, out.String(), errb.String()}
		if s.code != ExitUsage || !strings.Contains(s.stderr, "serve: inlet: inlet.") || !strings.Contains(s.stderr, ": not configured") || strings.Contains(s.stderr, "listening") {
			t.Fatalf("%q: %+v", body, s)
		}
	}
}

// Parity for the Inlet: GET /v1 advertises POST /v1/inlet/nit, and the
// command line can say everything the HTTP payload and <chimera-nit> say —
// the viewport included — so a nit sent either way is stored the same.
func TestM3_1_InletNitAdvertisedAndViewportMatchesHTTP(t *testing.T) {
	repo, cfg, _ := inletFixture(t)
	c := func(args ...string) result { return run(t, repo, nil, append(args, "--config", cfg)...) }
	srv := testServer(t, repo, cfg, nil, func(s *apiServer) {
		ctxCmd := &ctx{Context: context.Background(), inv: s.inv, flags: map[string]string{"config": cfg}}
		loaded, err := ctxCmd.loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		handler, err := ctxCmd.openInlet(loaded)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(handler.Close)
		s.inlet = handler
	})

	// Discovery: the route, its method, and the body it takes.
	var catalog helpJSON
	if r := call(t, "GET", srv.URL+"/v1", "", nil); r.status != 200 || json.Unmarshal([]byte(r.body), &catalog) != nil {
		t.Fatalf("%+v", r)
	}
	var nitCmd *commandJSON
	for i := range catalog.Commands {
		if catalog.Commands[i].Command == "inlet nit" {
			nitCmd = &catalog.Commands[i]
		}
	}
	if nitCmd == nil || nitCmd.HTTP == nil || nitCmd.HTTP.Route != inlet.Path || strings.Join(nitCmd.HTTP.Methods, ",") != "POST" || nitCmd.HTTP.Body != inlet.NitSchema {
		t.Fatalf("GET /v1 does not advertise the Inlet: %+v", nitCmd)
	}
	flags := map[string]bool{}
	for _, f := range nitCmd.Flags {
		flags[f.Flag] = true
	}
	for _, want := range []string{"--text", "--url", "--selector", "--viewport-w", "--viewport-h", "--dpr"} {
		if !flags[want] {
			t.Errorf("inlet nit lacks %s", want)
		}
	}

	// The same nit, once over HTTP as <chimera-nit> posts it, once from the
	// command line: the inbox holds the same payload twice.
	payload := `{"schema":"chimera.nit/v1","url":"https://app.example.com/cart","selector":"#total","viewport":{"w":1440,"h":900,"dpr":2},"text":"Total should use tabular figures."}`
	if posted := call(t, "POST", srv.URL+inlet.Path, payload, nil); posted.status != http.StatusAccepted {
		t.Fatalf("%+v", posted)
	}
	r := c("inlet", "nit", "--text", "Total should use tabular figures.", "--url", "https://app.example.com/cart", "--selector", "#total",
		"--viewport-w", "1440", "--viewport-h", "900", "--dpr", "2", "--json")
	if res := decodeJSON[inlet.Response](t, r); r.code != ExitOK || res.Status != inlet.StatusTriage {
		t.Fatalf("%+v", r)
	}
	inbox := decodeJSON[inboxResult](t, c("inlet", "inbox", "--json"))
	if inbox.Total != 2 {
		t.Fatalf("%+v", inbox)
	}
	var fromCLI, fromHTTP inlet.Nit
	if json.Unmarshal(inbox.Entries[0].Nit, &fromCLI) != nil || json.Unmarshal(inbox.Entries[1].Nit, &fromHTTP) != nil {
		t.Fatalf("%+v", inbox)
	}
	if fromCLI != fromHTTP || fromCLI.Viewport != (inlet.Viewport{W: 1440, H: 900, DPR: 2}) {
		t.Fatalf("command line %+v, HTTP %+v", fromCLI, fromHTTP)
	}
	// A fractional ratio, as a phone reports it.
	r = c("inlet", "nit", "--text", "tap target too small", "--url", "https://app.example.com/", "--viewport-w", "390", "--viewport-h", "844", "--dpr", "2.625", "--json")
	if r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	var phone inlet.Nit
	if latest := decodeJSON[inboxResult](t, c("inlet", "inbox", "--limit", "1", "--json")); json.Unmarshal(latest.Entries[0].Nit, &phone) != nil || phone.Viewport != (inlet.Viewport{W: 390, H: 844, DPR: 2.625}) {
		t.Fatalf("%+v", phone)
	}

	// A viewport out of range is a usage error; nothing is sent.
	for _, bad := range [][]string{{"--viewport-w", "-1"}, {"--viewport-h", "wide"}, {"--viewport-w", "100001"}, {"--dpr", "17"}, {"--dpr", "NaN"}, {"--dpr", "-0.5"}} {
		r := c(append([]string{"inlet", "nit", "--text", "x", "--url", "https://app.example.com/"}, bad...)...)
		if r.code != ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, bad[0]) || !strings.Contains(r.stderr, "nothing was sent") {
			t.Errorf("%v: %+v", bad, r)
		}
	}
	if after := decodeJSON[inboxResult](t, c("inlet", "inbox", "--json")); after.Total != 3 {
		t.Fatalf("a refused nit was stored: %d entries", after.Total)
	}
}
