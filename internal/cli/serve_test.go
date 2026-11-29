package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"chimera/pkg/config"
	"chimera/pkg/secretscan"
)

// testServer is the handler 'chimera serve' builds, on a loopback listener.
func testServer(t *testing.T, dir, cfg string, env map[string]string, tweak func(*apiServer)) *httptest.Server {
	t.Helper()
	full := map[string]string{"HOME": t.TempDir(), "TERM": "xterm-256color"}
	for k, v := range env {
		full[k] = v
	}
	s := &apiServer{inv: Invocation{Dir: dir, Env: func(k string) string { return full[k] }}, config: cfg, token: full["CHIMERA_SERVE_TOKEN"],
		gate: secretscan.New(nil), started: time.Now(), log: func(string) {}}
	if tweak != nil {
		tweak(s)
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

type reply struct {
	status int
	exit   string
	kind   string
	allow  string
	body   string
}

func call(t *testing.T, method, target, body string, header map[string]string) reply {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header.Get("X-Chimera-Exit"), resp.Header.Get("Content-Type"), resp.Header.Get("Allow"), string(raw)}
}

func schemaOf(t *testing.T, body string) string {
	t.Helper()
	var v struct {
		Schema string `json:"schema"`
	}
	line, _, _ := strings.Cut(body, "\n")
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		t.Fatalf("not JSON: %q", body)
	}
	return v.Schema
}

// Every command but serve answers --json, so no workflow needs a human
// reading a table: the flag is in every row of the command table.
func TestM3_1_EveryCommandAnswersJSON(t *testing.T) {
	for _, c := range commands {
		has := false
		for _, f := range c.Flags {
			has = has || f.Long == "json"
		}
		if has == (c.name() == "serve") {
			t.Errorf("%s: --json in table = %v", c.name(), has)
		}
	}

	// The commands that write: each answers one object with a schema, and the
	// plain form still prints the bare value a pipe wants.
	repo, cfg, env := laneFixture(t)
	c := func(args ...string) result { return run(t, repo, env, append(args, "--config", cfg)...) }
	object := func(r result, schema string) map[string]any {
		t.Helper()
		var v map[string]any
		if r.code != ExitOK || strings.Count(r.stdout, "\n") != 1 || json.Unmarshal([]byte(r.stdout), &v) != nil || v["schema"] != schema {
			t.Fatalf("want one %s object: %+v", schema, r)
		}
		return v
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"verdicts.json": `[{"id":"[M3-1]","criterion":"answers json","pass":true,"evidence":""}]` + "\n", "proof/log.txt": "ok\n"})
	packed := object(c("capsule", "pack", dir, "--intent", fxIntent, "--checkpoint", fxCheckpoint, "--json"), "chimera.capsule.pack/v1")
	addr, _ := packed["capsule"].(string)
	if plain := c("capsule", "pack", dir, "--intent", fxIntent, "--checkpoint", fxCheckpoint); plain.stdout != addr+"\n" {
		t.Fatalf("plain pack: %+v", plain)
	}
	if pushed := object(c("capsule", "push", dir, "--json"), "chimera.capsule.push/v1"); pushed["capsule"] != addr || pushed["uploaded"] != float64(3) || pushed["existing"] != float64(0) {
		t.Fatalf("%v", pushed)
	}
	if again := object(c("capsule", "write", dir, "--intent", fxIntent, "--checkpoint", fxCheckpoint, "--json"), "chimera.capsule.push/v1"); again["capsule"] != addr || again["existing"] != float64(3) {
		t.Fatalf("%v", again)
	}
	writeFiles(t, repo, map[string]string{"note.txt": "a change to attach evidence to\n"})
	commitAll(t, repo, "note")
	if attached := object(c("capsule", "attach", "HEAD", addr, "--json"), "chimera.capsule.attach/v1"); attached["capsule"] != addr || attached["intent"] != fxIntent ||
		attached["commit"] != gitOut(t, repo, "rev-parse", "HEAD") {
		t.Fatalf("%v", attached)
	}
	if locked := object(c("ring0", "lock", "--json"), "chimera.ring0.lock/v1"); locked["path"] != ".chimera/ring0.lock" || locked["files"] != float64(1) {
		t.Fatalf("%v", locked)
	}
	if rebuilt := object(c("ledger", "rebuild", "--json"), "chimera.ledger.index/v1"); rebuilt["capsules_added"] != float64(1) || rebuilt["traces"] != float64(0) || rebuilt["path"] == "" {
		t.Fatalf("%v", rebuilt)
	}
	if indexed := object(c("ledger", "index", "--json"), "chimera.ledger.index/v1"); indexed["capsules_added"] != float64(0) {
		t.Fatalf("%v", indexed)
	}
	// A stream is JSON lines, with or without the flag.
	dump := c("ledger", "dump", "--json")
	if dump.code != ExitOK || dump.stdout != c("ledger", "dump").stdout {
		t.Fatalf("dump --json differs")
	}
	for _, line := range strings.Split(strings.TrimSpace(dump.stdout), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("dump line is not JSON: %q", line)
		}
	}
}

func TestM3_1_HelpJSONIsTheCommandTable(t *testing.T) {
	dir := t.TempDir()
	r := run(t, dir, nil, "--help", "--json")
	var h helpJSON
	if err := json.Unmarshal([]byte(r.stdout), &h); err != nil || r.code != ExitOK || r.stderr != "" || h.Schema != "chimera.help/v1" {
		t.Fatalf("%v %d %q", err, r.code, r.stderr)
	}
	if len(h.Commands) != len(commands) || len(h.GlobalFlags) != len(globals) || h.ExitCodes["3"] != "pending" {
		t.Fatalf("%d commands, %d globals", len(h.Commands), len(h.GlobalFlags))
	}
	for i, c := range commands {
		got := h.Commands[i]
		if got.Command != c.name() || got.Summary != c.Summary || got.Usage != "chimera "+synopsis(c) || len(got.Flags) != len(c.Flags) ||
			got.MinArgs != c.MinArgs || got.MaxArgs != c.MaxArgs || got.Reads != c.Reads {
			t.Errorf("%s: %+v", c.name(), got)
		}
		switch {
		case c.name() == "inlet nit":
			// Answered by the Inlet's own handler, advertised all the same.
			if got.HTTP == nil || got.HTTP.Route != "/v1/inlet/nit" || strings.Join(got.HTTP.Methods, ",") != "POST" || got.HTTP.Body != "chimera.nit/v1" {
				t.Errorf("%s: http = %+v", c.name(), got.HTTP)
			}
		case c.Local && got.HTTP != nil, !c.Local && got.HTTP == nil:
			t.Errorf("%s: http = %+v", c.name(), got.HTTP)
		case !c.Local && (got.HTTP.Route != "/v1/"+strings.Join(c.Path, "/") || (len(got.HTTP.Methods) == 2) != c.Reads):
			t.Errorf("%s: http = %+v", c.name(), got.HTTP)
		}
	}
	// -K is spelled as it is typed; its request key is the long name.
	for _, c := range h.Commands {
		if c.Command == "bench" {
			for _, f := range c.Flags {
				if f.Name == "k" && f.Flag != "-K" {
					t.Errorf("bench k: %+v", f)
				}
			}
		}
	}
	// One command, one noun, either flag order.
	one := run(t, dir, nil, "trail", "search", "--json", "--help")
	if err := json.Unmarshal([]byte(one.stdout), &h); err != nil || len(h.Commands) != 1 || h.Commands[0].Command != "trail search" || len(h.Commands[0].Detail) == 0 {
		t.Fatalf("%+v", one)
	}
	group := run(t, dir, nil, "--json", "ledger", "--help")
	if err := json.Unmarshal([]byte(group.stdout), &h); err != nil || len(h.Commands) != 6 {
		t.Fatalf("%+v", group)
	}
	// Without --json, help is the text it always was.
	if text := run(t, dir, nil, "--help"); !strings.HasPrefix(text.stdout, "usage: chimera") {
		t.Fatalf("%+v", text)
	}
}

// Parity by construction: 'chimera serve' has no handlers of its own. Every
// row of the command table is an endpoint, and nothing else is.
func TestM3_1_EveryCommandIsAnEndpoint(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	srv := testServer(t, repo, cfg, nil, nil)

	catalog := call(t, "GET", srv.URL+"/v1", "", nil)
	cli := run(t, repo, nil, "--help", "--json")
	if catalog.status != 200 || catalog.body != cli.stdout || catalog.kind != "application/json" {
		t.Fatalf("GET /v1 is not --help --json: %d", catalog.status)
	}
	exposed := 0
	for _, c := range commands {
		target := srv.URL + "/v1/" + strings.Join(c.Path, "/")
		if c.Local {
			// serve is not an endpoint of itself; the Inlet answers /v1/inlet/nit.
			if r := call(t, "POST", target, `{}`, nil); r.status != http.StatusNotFound {
				t.Errorf("%s: local command answered %d", c.name(), r.status)
			}
			continue
		}
		exposed++
		// POST always reaches the command: whatever it answers, it answers as
		// that command, in JSON, with its exit code.
		r := call(t, "POST", target, `{}`, nil)
		// (ledger dump is a stream of canonical rows: JSON lines, no envelope.)
		if r.status == http.StatusNotFound || r.status == http.StatusMethodNotAllowed || r.exit == "" || (schemaOf(t, r.body) == "" && c.name() != "ledger dump") {
			t.Errorf("%s: POST %d exit %q body %q", c.name(), r.status, r.exit, r.body)
		}
		if want := map[string]int{"0": 200, "1": 422, "2": 400, "3": 202}[r.exit]; r.status != want {
			t.Errorf("%s: exit %s answered %d", c.name(), r.exit, r.status)
		}
		// GET only where nothing is written.
		g := call(t, "GET", target, "", nil)
		if c.Reads == (g.status == http.StatusMethodNotAllowed) {
			t.Errorf("%s: reads=%v but GET answered %d", c.name(), c.Reads, g.status)
		}
		if !c.Reads && (g.allow != "POST" || g.exit != "2" || schemaOf(t, g.body) != "chimera.error/v1") {
			t.Errorf("%s: GET refusal: %+v", c.name(), g)
		}
		if p := call(t, "PUT", target, `{}`, nil); p.status != http.StatusMethodNotAllowed {
			t.Errorf("%s: PUT answered %d", c.name(), p.status)
		}
	}
	if exposed != len(commands)-2 {
		t.Fatalf("%d of %d commands exposed", exposed, len(commands))
	}
	// A command that takes --html or --out writes files, so it is not a GET.
	for _, c := range commands {
		for _, f := range c.Flags {
			if (f.Long == "html" || f.Long == "out" || f.Long == "apply") && c.Reads {
				t.Errorf("%s reads but takes --%s", c.name(), f.Long)
			}
		}
	}
	for _, path := range []string{"/", "/v2/version", "/v1/nope", "/v1/trail/search/extra", "/v1/serve"} {
		if r := call(t, "GET", srv.URL+path, "", nil); r.status != http.StatusNotFound || schemaOf(t, r.body) != "chimera.error/v1" {
			t.Errorf("%s: %+v", path, r)
		}
	}
	if r := call(t, "POST", srv.URL+"/v1", `{}`, nil); r.status != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1: %+v", r)
	}
}

// The same question gets the same bytes on either surface, and the exit code
// arrives as the status.
func TestM3_1_HTTPAnswersWhatTheCommandLineAnswers(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	srv := testServer(t, repo, cfg, nil, nil)
	c := func(args ...string) result { return run(t, repo, nil, append(args, "--config", cfg)...) }

	// A run requested over HTTP is the run the command line would have made.
	posted := call(t, "POST", srv.URL+"/v1/run", `{"flags":{"intent":"folio","lane":"fast","brief":"greet.sh must print hello"}}`, nil)
	if posted.status != 200 || posted.exit != "0" || schemaOf(t, posted.body) != "chimera.run/v1" {
		t.Fatalf("%+v", posted)
	}
	var first runResult
	json.Unmarshal([]byte(posted.body), &first)
	if !first.Pass || first.Timing == nil || first.Lane.Harness != "fast-agent" {
		t.Fatalf("%+v", first)
	}
	slow := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "slow", "--json"))

	same := func(method, path, body string, args ...string) reply {
		t.Helper()
		got := call(t, method, srv.URL+path, body, nil)
		want := c(append(args, "--json")...)
		status := map[int]int{0: 200, 1: 422, 2: 400, 3: 202}[want.code]
		if got.body != want.stdout || got.status != status || got.exit != string(rune('0'+want.code)) {
			t.Fatalf("%s %s\n http %d %s\n cli  %d %s", method, path, got.status, got.body, want.code, want.stdout)
		}
		return got
	}
	// Reads answer GET with flags as query parameters, and POST with a body.
	same("GET", "/v1/trail/search?query=misspelled", "", "trail", "search", "--query", "misspelled")
	same("POST", "/v1/trail/search", `{"flags":{"query":"misspelled"}}`, "trail", "search", "--query", "misspelled")
	same("POST", "/v1/trail/search", `{"args":["misspelled"],"flags":{"kind":"decision","limit":1}}`, "trail", "search", "misspelled", "--kind", "decision", "--limit", "1")
	same("GET", "/v1/trail/search?arg=misspelled&limit=1", "", "trail", "search", "misspelled", "--limit", "1")
	slowHTTP := same("GET", "/v1/trail/search?slow-over=900ms&phase=execute", "", "trail", "search", "--slow-over", "900ms", "--phase", "execute")
	if !strings.Contains(slowHTTP.body, slow.Capsule) || strings.Contains(slowHTTP.body, first.Capsule) {
		t.Fatalf("%s", slowHTTP.body)
	}
	same("GET", "/v1/trail/search?anomalous=true&query=misspelled", "", "trail", "search", "--anomalous", "--query", "misspelled")
	same("POST", "/v1/trail/search", `{"flags":{"anomalous":true,"slow-over":900}}`, "trail", "search", "--anomalous", "--slow-over", "900")
	same("POST", "/v1/trail/search", `{"flags":{"anomalous":false,"json":true}}`, "trail", "search")
	same("GET", "/v1/trail/show?arg="+slow.Capsule+"&kind=tool", "", "trail", "show", slow.Capsule, "--kind", "tool")
	same("POST", "/v1/trail/show", `{"args":["`+slow.Capsule+`"]}`, "trail", "show", slow.Capsule)
	same("GET", "/v1/ledger/status", "", "ledger", "status")
	same("GET", "/v1/ledger/query?arg=hello", "", "ledger", "query", "hello")
	same("POST", "/v1/capsule/get", `{"args":["`+slow.Capsule+`"]}`, "capsule", "get", slow.Capsule)
	same("GET", "/v1/lint/tenant-leak", "", "lint", "tenant-leak")
	// A stream stays a stream.
	if d := same("GET", "/v1/ledger/dump", "", "ledger", "dump"); d.kind != "application/x-ndjson" {
		t.Fatalf("dump content type %q", d.kind)
	}
	// Exit 2 is 400; exit 1 is 422; both are chimera.error/v1 with the same message.
	if r := same("GET", "/v1/trail/search?slow-over=soon", "", "trail", "search", "--slow-over", "soon"); r.status != 400 {
		t.Fatalf("%+v", r)
	}
	if r := same("POST", "/v1/trail", `{"args":["nope..HEAD"]}`, "trail", "nope..HEAD"); r.status != 400 {
		t.Fatalf("%+v", r)
	}
	if r := same("GET", "/v1/trail/show?arg=sha256:"+strings.Repeat("0", 64), "", "trail", "show", "sha256:"+strings.Repeat("0", 64)); r.status != 422 {
		t.Fatalf("%+v", r)
	}
	// A positional that looks like a flag is still a positional: it is the
	// text searched for, and it switches nothing on.
	if r := call(t, "POST", srv.URL+"/v1/trail/search", `{"args":["--anomalous"]}`, nil); r.status != 200 ||
		!strings.Contains(r.body, `"query":"--anomalous"`) || !strings.Contains(r.body, `"anomalous":false`) {
		t.Fatalf("%+v", r)
	}

	// Exit 3 is 202: an unreachable store leaves the answer pending.
	down := testServer(t, repo, cfg, map[string]string{"CHIMERA_STORE_ENDPOINT": "http://127.0.0.1:1", "CHIMERA_STORE_BUCKET": "acme-capsules",
		"CHIMERA_S3_ACCESS_KEY_ID": "test-access", "CHIMERA_S3_SECRET_ACCESS_KEY": "test-secret-value"}, nil)
	packed := t.TempDir()
	writeFiles(t, packed, map[string]string{"proof/log.txt": "ok\n"})
	if r := c("capsule", "pack", packed, "--intent", fxIntent, "--checkpoint", fxCheckpoint); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	body, _ := json.Marshal(map[string]any{"args": []string{packed}})
	if r := call(t, "POST", down.URL+"/v1/capsule/push", string(body), nil); r.status != http.StatusAccepted || r.exit != "3" ||
		!strings.Contains(r.body, `"code":3`) || !strings.Contains(r.body, "upload unconfirmed") {
		t.Fatalf("pending: %+v", r)
	}

	// What a request may not say.
	for body, want := range map[string]string{
		`{"flags":{"bogus":1}}`:              "--bogus: unknown flag",
		`{"flags":{"config":"/etc/passwd"}}`: "--config: not available over HTTP",
		`{"flags":{"help":true}}`:            "--help: not available over HTTP",
		`{"flags":{"anomalous":"yes"}}`:      "--anomalous: takes true or false",
		`{"flags":{"query":["a","b"]}}`:      "--query: takes a string or a number",
		`{"flags":{"query":{"a":1}}}`:        "--query: takes a string or a number",
		`{"argv":["trail"]}`:                 "body must be {",
		`not json`:                           "body must be {",
		`{"args":"misspelled"}`:              "body must be {",
		`{"flags":{"query":"` + strings.Repeat("x", maxRequestBody) + `"}}`: "request body unreadable or over",
	} {
		r := call(t, "POST", srv.URL+"/v1/trail/search", body, nil)
		if r.status != 400 || r.exit != "2" || !strings.Contains(r.body, want) || schemaOf(t, r.body) != "chimera.error/v1" {
			t.Errorf("%.40s: %d %s", body, r.status, r.body)
		}
	}
	// Repeatable flags take arrays; -K takes a number.
	if r := call(t, "POST", srv.URL+"/v1/preflight", `{"flags":{"paths":["greet.sh","verify"]}}`, nil); r.status != 200 || !strings.Contains(r.body, `"paths":["greet.sh","verify"]`) {
		t.Fatalf("%+v", r)
	}
	if r := call(t, "POST", srv.URL+"/v1/bench", `{"flags":{"k":2,"matrix":"missing.yaml"}}`, nil); r.status != 400 || !strings.Contains(r.body, "cannot read matrix") {
		t.Fatalf("%+v", r)
	}
	// A body that is not declared JSON is refused before it is read as one.
	req, _ := http.NewRequest("POST", srv.URL+"/v1/trail/search", strings.NewReader(`{"flags":{"query":"misspelled"}}`))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("text/plain body answered %d", resp.StatusCode)
	}
}

// A lane requested while another write is running waits its turn, and the
// wait is its queued phase.
func TestM3_2_AnHTTPWriteThatWaitsItsTurnIsChargedTheWait(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	srv := testServer(t, repo, cfg, nil, nil)
	var wg sync.WaitGroup
	replies := make([]reply, 2)
	for i, laneName := range []string{"slow", "fast"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replies[i] = call(t, "POST", srv.URL+"/v1/run", `{"flags":{"intent":"folio","lane":"`+laneName+`"}}`, nil)
		}()
		time.Sleep(300 * time.Millisecond) // the slow lane holds the turn first
	}
	wg.Wait()
	var slow, fast runResult
	if json.Unmarshal([]byte(replies[0].body), &slow) != nil || json.Unmarshal([]byte(replies[1].body), &fast) != nil || !slow.Pass || !fast.Pass {
		t.Fatalf("%+v", replies)
	}
	if fast.Timing.QueuedMS < 400 || fast.Timing.Dominant != "queued" || !fast.Timing.Anomaly || slow.Timing.QueuedMS > 300 {
		t.Fatalf("fast %+v\nslow %+v", fast.Timing, slow.Timing)
	}
}

func TestM3_1_ServeIsClosedToAnyoneWhoShouldNotReachIt(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	token := "serve-" + genTerm(t) + genTerm(t)

	// With a token: every /v1 request needs its bearer; /healthz does not.
	guarded := testServer(t, repo, cfg, map[string]string{"CHIMERA_SERVE_TOKEN": token}, nil)
	for _, h := range []map[string]string{nil, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic " + token}, {"Authorization": "Bearer " + token + "x"}} {
		for _, path := range []string{"/v1", "/v1/version", "/v1/run"} {
			r := call(t, "POST", guarded.URL+path, `{}`, h)
			if r.status != http.StatusUnauthorized || strings.Contains(r.body, token) || schemaOf(t, r.body) != "chimera.error/v1" {
				t.Errorf("%s %v: %+v", path, h, r)
			}
		}
	}
	auth := map[string]string{"Authorization": "Bearer " + token}
	if r := call(t, "GET", guarded.URL+"/v1/version", "", auth); r.status != 200 || schemaOf(t, r.body) != "chimera.version/v1" {
		t.Fatalf("%+v", r)
	}
	// With a token the host need not be loopback: that is what the token is for.
	if r := call(t, "GET", guarded.URL+"/v1/version", "", map[string]string{"Authorization": "Bearer " + token, "Host": "chimera.example.com"}); r.status != 200 {
		t.Fatalf("%+v", r)
	}
	health := call(t, "GET", guarded.URL+"/healthz", "", nil)
	var hz struct {
		Schema, Status, Version, Release, Go string
		Commands                             int
		Inlet                                bool
	}
	if err := json.Unmarshal([]byte(health.body), &hz); err != nil || health.status != 200 || hz.Schema != "chimera.health/v1" || hz.Status != "ok" ||
		hz.Go == "" || hz.Version == "" || hz.Commands != len(commands)-2 || hz.Inlet {
		t.Fatalf("%+v %v", health, err)
	}
	// The serve token is a secret like any other: no lane, and no output, sees it.
	if r := call(t, "POST", guarded.URL+"/v1/run", `{"flags":{"intent":"folio","lane":"fast"}}`, auth); r.status != 200 || strings.Contains(r.body, token) {
		t.Fatalf("%+v", r)
	}

	// Without a token the listener is loopback, and so must the request's host
	// be; and a browser on another origin is refused either way.
	open := testServer(t, repo, cfg, nil, nil)
	if r := call(t, "GET", open.URL+"/v1/version", "", map[string]string{"Host": "rebound.example.com"}); r.status != http.StatusForbidden || r.exit != "1" {
		t.Fatalf("%+v", r)
	}
	u, _ := url.Parse(open.URL)
	if r := call(t, "GET", open.URL+"/v1/version", "", map[string]string{"Host": "localhost:" + u.Port()}); r.status != 200 {
		t.Fatalf("%+v", r)
	}
	for _, srv := range []string{open.URL, guarded.URL} {
		r := call(t, "POST", srv+"/v1/run", `{"flags":{"intent":"folio","lane":"fast"}}`, map[string]string{"Origin": "https://page.example.com", "Authorization": "Bearer " + token})
		if r.status != http.StatusForbidden {
			t.Fatalf("cross-origin: %+v", r)
		}
	}
	if r := call(t, "GET", open.URL+"/v1/version", "", map[string]string{"Origin": open.URL}); r.status != 200 {
		t.Fatalf("same-origin: %+v", r)
	}
	// Without the inlet block there is no Inlet to post to.
	if r := call(t, "POST", open.URL+"/v1/inlet/nit", `{"text":"x"}`, nil); r.status != http.StatusNotFound || !strings.Contains(r.body, "inlet: not configured") {
		t.Fatalf("%+v", r)
	}
}

// syncBuffer is a writer two goroutines may share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestM3_1_ServeListensOnLoopbackAndRefusesAnOpenAddressWithoutAToken(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	token := "serve-" + genTerm(t) + genTerm(t)
	// Not loopback, no token: nothing is attempted, and the token is named, not shown.
	r := run(t, repo, nil, "serve", "--addr", "0.0.0.0:0", "--config", cfg)
	if r.code != ExitUsage || r.stderr != "chimera: serve: --addr: not loopback and CHIMERA_SERVE_TOKEN is <unset>; export a token, or listen on 127.0.0.1\n" {
		t.Fatalf("%+v", r)
	}
	for _, args := range [][]string{{"serve", "--addr", "nonsense"}, {"serve", "extra"}, {"serve", "--json"}} {
		if r := run(t, repo, nil, append(args, "--config", cfg)...); r.code != ExitUsage {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := run(t, repo, map[string]string{"CHIMERA_SENTRY_DSN": "not-a-dsn"}, "serve", "--addr", "127.0.0.1:0", "--config", cfg); r.code != ExitUsage ||
		!strings.Contains(r.stderr, "CHIMERA_SENTRY_DSN: not a DSN") {
		t.Fatalf("%+v", r)
	}

	// The real command: listen, answer, and stop cleanly when interrupted.
	for _, env := range []map[string]string{nil, {"CHIMERA_SERVE_TOKEN": token}} {
		full := map[string]string{"HOME": t.TempDir()}
		for k, v := range env {
			full[k] = v
		}
		addr := "127.0.0.1:0"
		if env != nil {
			addr = "0.0.0.0:0" // allowed now: the token guards it
		}
		ctx, cancel := context.WithCancel(context.Background())
		var stdout, stderr syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- Run(ctx, Invocation{Args: []string{"serve", "--addr", addr, "--config", cfg}, Dir: repo, Stdout: &stdout, Stderr: &stderr,
				Env: func(k string) string { return full[k] }})
		}()
		listening := regexp.MustCompile(`serve: listening on http://\S+:(\d+)  (\d+) commands under /v1, GET /healthz; (.*)\n`)
		var m []string
		for deadline := time.Now().Add(10 * time.Second); m == nil && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			m = listening.FindStringSubmatch(stderr.String())
		}
		if m == nil {
			cancel()
			t.Fatalf("never listened: %q", stderr.String())
		}
		base := "http://127.0.0.1:" + m[1]
		wantAccess := "loopback only, no token"
		header := map[string]string{}
		if env != nil {
			wantAccess = "bearer token required"
			header["Authorization"] = "Bearer " + token
		}
		if m[3] != wantAccess {
			t.Fatalf("access line %q", m[3])
		}
		if h := call(t, "GET", base+"/healthz", "", nil); h.status != 200 || !strings.Contains(h.body, `"status":"ok"`) {
			t.Fatalf("%+v", h)
		}
		if v := call(t, "GET", base+"/v1/version", "", header); v.status != 200 || schemaOf(t, v.body) != "chimera.version/v1" {
			t.Fatalf("%+v", v)
		}
		if env != nil {
			if v := call(t, "GET", base+"/v1/version", "", nil); v.status != http.StatusUnauthorized {
				t.Fatalf("%+v", v)
			}
		}
		cancel()
		select {
		case code := <-done:
			if code != ExitOK || stdout.String() != "" {
				t.Fatalf("serve exited %d, stdout %q", code, stdout.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not stop")
		}
		// One access line per request, path only, and never the token.
		log := stderr.String()
		if !strings.Contains(log, `"method":"GET","path":"/v1/version","status":200,"exit":"0"`) || strings.Contains(log, token) {
			t.Fatalf("access log: %q", log)
		}
	}
}

// A handler that panics is a server error: answered as 500 in the error
// envelope, and forwarded to the operator's sink with its message screened.
func TestM3_1_ServerErrorsAreForwardedToTheEnvSuppliedSink(t *testing.T) {
	var mu sync.Mutex
	var got []string
	var gotAuth, gotPath string
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, gotAuth, gotPath = append(got, string(raw)), r.Header.Get("X-Sentry-Auth"), r.URL.Path
		mu.Unlock()
	}))
	defer sinkSrv.Close()
	key := genTerm(t)
	u, _ := url.Parse(sinkSrv.URL)
	sink, err := newErrorSink("http://"+key+"@"+u.Host+"/42", "rev-abc")
	if err != nil || sink == nil {
		t.Fatal(err)
	}
	token := "ghp_" + strings.Repeat("b", 36)
	srv := testServer(t, t.TempDir(), "", nil, func(s *apiServer) {
		s.sink = sink
		s.inlet = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("upstream said " + token) })
	})
	r := call(t, "POST", srv.URL+"/v1/inlet/nit", `{}`, nil)
	if r.status != http.StatusInternalServerError || schemaOf(t, r.body) != "chimera.error/v1" || strings.Contains(r.body, token) {
		t.Fatalf("%+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || gotPath != "/api/42/envelope/" || !strings.Contains(gotAuth, "sentry_key="+key) {
		t.Fatalf("sink got %d envelopes at %q auth %q", len(got), gotPath, gotAuth)
	}
	lines := strings.Split(strings.TrimSpace(got[0]), "\n")
	var event struct {
		Level, Release, Message string
		Tags                    map[string]string
	}
	if len(lines) != 3 || lines[1] != `{"type":"event"}` || json.Unmarshal([]byte(lines[2]), &event) != nil {
		t.Fatalf("envelope: %q", got[0])
	}
	if event.Level != "error" || event.Release != "rev-abc" || event.Tags["route"] != "/v1/inlet/nit" || event.Message != "[screened: forge-token]" {
		t.Fatalf("%+v", event)
	}
	// No DSN, no sink: nothing is sent and nothing breaks.
	if none, err := newErrorSink("", "rev"); none != nil || err != nil {
		t.Fatal("empty DSN made a sink")
	}
	var nilSink *errorSink
	nilSink.capture("x", "/", nil)
	// The DSN is a secret: it comes from env and is a gate term.
	found := false
	for _, k := range config.SecretEnv {
		found = found || k == "CHIMERA_SENTRY_DSN"
	}
	if !found {
		t.Fatal("CHIMERA_SENTRY_DSN is not treated as a secret")
	}
	_ = filepath.Join
}

// An interrupt reaches the commands that are running, not only the listener:
// the lane is cancelled, its sandbox is torn down, and serve exits.
func TestM3_1_InterruptingServeCancelsARunningCommand(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	hang := writeConfig(t, strings.Replace(readFile(t, cfg), `"AGENT_SLEEP=1 sh agent.sh"`, `"AGENT_SLEEP=60 sh agent.sh"`, 1))
	full := map[string]string{"HOME": t.TempDir()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, Invocation{Args: []string{"serve", "--addr", "127.0.0.1:0", "--config", hang}, Dir: repo, Stdout: &stdout, Stderr: &stderr,
			Env: func(k string) string { return full[k] }})
	}()
	listening := regexp.MustCompile(`listening on http://\S+:(\d+) `)
	var m []string
	for deadline := time.Now().Add(10 * time.Second); m == nil && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		m = listening.FindStringSubmatch(stderr.String())
	}
	if m == nil {
		t.Fatalf("never listened: %q", stderr.String())
	}
	base := "http://127.0.0.1:" + m[1]
	// The first requests arrive together: the routing table is built once.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := call(t, "GET", base+"/v1/version", "", nil); r.status != 200 {
				t.Errorf("first request: %+v", r)
			}
		}()
	}
	wg.Wait()
	// A path with control bytes is still one valid JSON access line.
	call(t, "GET", base+"/v1/%7f%01x", "", nil)

	replied := make(chan reply, 1)
	go func() { replied <- call(t, "POST", base+"/v1/run", `{"flags":{"intent":"folio","lane":"slow"}}`, nil) }()
	// Wait until the lane's sandbox exists, then interrupt.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(gitOut(t, repo, "worktree", "list"), "chimera-lane-") && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	began := time.Now()
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("serve exited %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop: the running command never saw the interrupt")
	}
	if waited := time.Since(began); waited > 15*time.Second {
		t.Fatalf("serve took %s to stop", waited)
	}
	select {
	case r := <-replied:
		if r.status == 200 {
			t.Fatalf("the cancelled run answered 200: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled request never returned")
	}
	if list := gitOut(t, repo, "worktree", "list"); strings.Contains(list, "chimera-lane-") {
		t.Fatalf("the lane's sandbox outlived the interrupt:\n%s", list)
	}
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) < 18 {
		t.Fatalf("access log: %q", stderr.String())
	}
	for _, line := range lines[1:] {
		var entry accessLine
		if !strings.HasPrefix(line, "{") {
			continue // the lane's own progress and error lines
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil || entry.Method == "" || entry.Status == 0 {
			t.Fatalf("access line is not JSON: %q", line)
		}
	}
}

// A POST that declares any type but JSON is never a command, body or no
// body: a form posted by a page carries a type, and it is not this one.
func TestM3_1_OnlyJSONPostsAreCommands(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	srv := testServer(t, repo, cfg, nil, nil)
	post := func(contentType, body string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/version", strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		contentType, body string
		want              int
	}{
		{"application/json", `{}`, 200}, {"application/json; charset=utf-8", `{"flags":{}}`, 200}, {"application/json", ``, 200}, {"", ``, 200},
		{"text/plain", ``, 400}, {"text/plain", ` `, 400}, {"application/x-www-form-urlencoded", `a=b`, 400}, {"multipart/form-data; boundary=x", ``, 400},
		{"", `{}`, 400}, {"text/plain", `{}`, 400},
	} {
		if got := post(c.contentType, c.body); got != c.want {
			t.Errorf("Content-Type %q body %q: %d, want %d", c.contentType, c.body, got, c.want)
		}
	}
}

// /healthz needs no token, but the Origin and Host rules are not the token's:
// they hold for every request, the probe included (DESIGN.md §1.6).
func TestM3_1_HealthzKeepsTheOriginAndHostRules(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	open := testServer(t, repo, cfg, nil, nil)
	if r := call(t, "GET", open.URL+"/healthz", "", nil); r.status != 200 || schemaOf(t, r.body) != "chimera.health/v1" {
		t.Fatalf("%+v", r)
	}
	for _, h := range []map[string]string{{"Host": "chimera.example.com"}, {"Origin": "https://evil.example.com"}} {
		if r := call(t, "GET", open.URL+"/healthz", "", h); r.status != http.StatusForbidden || schemaOf(t, r.body) != "chimera.error/v1" || strings.Contains(r.body, `"release"`) {
			t.Fatalf("%v: %+v", h, r)
		}
	}
	// With a token, any host may probe; another origin still may not.
	token := "serve-" + genTerm(t) + genTerm(t)
	guarded := testServer(t, repo, cfg, map[string]string{"CHIMERA_SERVE_TOKEN": token}, nil)
	if r := call(t, "GET", guarded.URL+"/healthz", "", map[string]string{"Host": "chimera.example.com"}); r.status != 200 {
		t.Fatalf("%+v", r)
	}
	if r := call(t, "GET", guarded.URL+"/healthz", "", map[string]string{"Origin": "https://evil.example.com"}); r.status != http.StatusForbidden {
		t.Fatalf("%+v", r)
	}
}

// An empty stream is an answer: over HTTP it is the same zero bytes the
// command line prints, with the exit code as the status, not an error object.
func TestM3_1_AnEmptyStreamAnswersNoBytesOverHTTP(t *testing.T) {
	// An empty store and no work tree: a Ledger with nothing in it.
	repo, state := t.TempDir(), t.TempDir()
	cfg := writeConfig(t, "store:\n  endpoint: file://"+filepath.Join(state, "store")+"\nledger:\n  path: "+filepath.Join(state, "ledger.db")+"\n")
	if r := run(t, repo, nil, "ledger", "rebuild", "--config", cfg); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	cli := run(t, repo, nil, "ledger", "dump", "--json", "--config", cfg)
	if cli.code != ExitOK || cli.stdout != "" {
		t.Fatalf("%+v", cli)
	}
	srv := testServer(t, repo, cfg, nil, nil)
	for _, method := range []string{"GET", "POST"} {
		r := call(t, method, srv.URL+"/v1/ledger/dump", "", nil)
		if r.status != 200 || r.exit != "0" || r.body != cli.stdout {
			t.Fatalf("%s: %+v", method, r)
		}
	}
}
