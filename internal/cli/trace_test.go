package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/objstore"
)

// tracingAgent fixes the typo and reports what it did in the trace file, the
// way a real harness reports its prompts, tool calls, and decisions.
const tracingAgent = `#!/bin/sh
printf '%s\n' '{"kind":"prompt","text":"system: you fix shell scripts"}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"tool","name":"grep","input":"grep -n helo greet.sh","output":"2:echo helo","exit":0,"wall_ms":3}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"decision","text":"the greeting is misspelled; replace helo with hello"}' >> "$CHIMERA_TRACE_FILE"
sleep "${AGENT_SLEEP:-0}"
sed -i.bak s/helo/hello/ greet.sh && rm greet.sh.bak
printf '%s\n' '{"kind":"artifact","path":"greet.sh","text":"fixed greeting"}' >> "$CHIMERA_TRACE_FILE"
echo fixed
`

// traceFixture is a repository, a directory store, and a Ledger, with a fast
// lane and one whose harness takes a second: far past the 700ms its
// two-line change is allowed.
func traceFixture(t *testing.T) (repo, cfg, state string) {
	t.Helper()
	repo = fixtureRepo(t, map[string]string{
		"greet.sh": "#!/bin/sh\necho helo\n", "verify/check.sh": greetVerifier, "agent.sh": tracingAgent,
		"PRODUCT.md": "# product\ngreeting must say hello\n", "DESIGN.md": "# design\n",
	})
	state = t.TempDir()
	cfg = writeConfig(t, `store:
  endpoint: file://`+filepath.Join(state, "store")+`
ledger:
  path: `+filepath.Join(state, "ledger.db")+`
harnesses:
  fast-agent: { command: ["sh", "agent.sh"], timeout: 30s }
  slow-agent: { command: ["sh", "-c", "AGENT_SLEEP=1 sh agent.sh"], timeout: 30s }
  leaky-agent:
    command: ["sh", "-c", "printf '{\"kind\":\"tool\",\"name\":\"env\",\"output\":\"TOKEN=ghp_%s\"}\\n' \"$(printf %036d 7 | tr 0 a)\" >> \"$CHIMERA_TRACE_FILE\""]
    timeout: 30s
verifiers:
  default: { command: ["sh", "verify/check.sh"], timeout: 30s }
lanes:
  fast: { model: example-model, harness: fast-agent, effort: low }
  slow: { model: example-model, harness: slow-agent, effort: high }
  leaky: { model: example-model, harness: leaky-agent }
timing:
  budget: 700ms
  per_line: 1ms
`)
	return repo, cfg, state
}

func decodeJSON[T any](t *testing.T, r result) T {
	t.Helper()
	var v T
	if strings.Count(r.stdout, "\n") != 1 {
		t.Fatalf("stdout is not one JSON line: %+v", r)
	}
	if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	return v
}

func TestM3_2_RunReportsWhereItsWallClockWent(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	c := func(args ...string) result { return run(t, repo, nil, append(args, "--config", cfg)...) }

	r := c("run", "--intent", "folio", "--lane", "fast", "--brief", "greet.sh must print hello", "--json")
	if r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	res := decodeJSON[runResult](t, r)
	tm := res.Timing
	if tm == nil || res.Scope == nil || *res.Scope != (capsule.Scope{Files: 1, Lines: 2}) {
		t.Fatalf("%+v", res)
	}
	if sum := tm.QueuedMS + tm.BootMS + tm.ExecuteMS + tm.VerifyMS + tm.CollectMS; sum != tm.TotalMS || tm.TotalMS != res.WallMS+tm.QueuedMS {
		t.Fatalf("phases do not sum: %+v wall %d", tm, res.WallMS)
	}
	// 700ms plus 1ms for each of two changed lines.
	if tm.BudgetMS != 702 || tm.Dominant == "" {
		t.Fatalf("%+v", tm)
	}

	// A slow run still passes: an anomaly is a finding about time, not a verdict.
	s := c("run", "--intent", "folio", "--lane", "slow")
	if s.code != ExitOK || !strings.Contains(s.stdout, "VERDICT     PASS") || !strings.Contains(s.stdout, "\nTIMING      ") ||
		!strings.Contains(s.stdout, "; budget 0.70s; ANOMALY (execute)\n") {
		t.Fatalf("%+v", s)
	}
	sj := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "slow", "--json"))
	if !sj.Pass || !sj.Timing.Anomaly || sj.Timing.Dominant != "execute" || sj.Timing.ExecuteMS < 1000 || sj.Timing.TotalMS <= sj.Timing.BudgetMS {
		t.Fatalf("%+v", sj.Timing)
	}
}

func TestM3_3_TrailSearchAndShowEndToEnd(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	c := func(args ...string) result { return run(t, repo, nil, append(args, "--config", cfg)...) }

	// Searching a Ledger that does not exist is an error with a next action.
	if r := c("trail", "search", "--query", "anything"); r.code != ExitError || !strings.HasSuffix(r.stderr, "; run 'chimera ledger rebuild'\n") {
		t.Fatalf("%+v", r)
	}
	fast := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "fast", "--brief", "greet.sh must print hello", "--json"))
	slow := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "slow", "--json"))

	// By what the trace says: a decision the harness reported.
	r := c("trail", "search", "--query", "greeting misspelled", "--json")
	found := decodeJSON[searchResult](t, r)
	if r.code != ExitOK || found.Schema != "chimera.trail.search/v1" || found.Query != "greeting misspelled" || found.Total != 2 || len(found.Runs) != 2 || found.SlowOverMS != nil {
		t.Fatalf("%+v", r)
	}
	for _, run := range found.Runs {
		if run.Matches != 1 || len(run.Hits) != 1 || run.Hits[0].Kind != "decision" || run.Hits[0].Step != "harness" ||
			run.Hits[0].Snippet != "the greeting is misspelled; replace helo with hello" || !run.Timed || !run.Pass {
			t.Fatalf("%+v", run)
		}
	}
	// The positional form means the same; giving both is a usage error.
	if p := c("trail", "search", "greeting misspelled", "--json"); p.stdout != r.stdout {
		t.Fatalf("positional differs:\n%s\n%s", p.stdout, r.stdout)
	}
	if again := c("trail", "search", "--query", "greeting misspelled", "--json"); again.stdout != r.stdout {
		t.Fatal("the same search gave different bytes")
	}
	// The prompt Chimera handed the harness, and the one the harness reports.
	prompts := decodeJSON[searchResult](t, c("trail", "search", "--query", "greet.sh must print hello", "--kind", "prompt", "--json"))
	if prompts.Total != 1 || prompts.Runs[0].Capsule != fast.Capsule || prompts.Runs[0].Hits[0].Step != "lane" {
		t.Fatalf("%+v", prompts)
	}
	if tools := decodeJSON[searchResult](t, c("trail", "search", "grep", "--kind", "tool", "--json")); tools.Total != 2 || tools.Runs[0].Hits[0].Snippet != "grep grep -n helo greet.sh" {
		t.Fatalf("%+v", tools)
	}

	// By where the wall clock went.
	over := decodeJSON[searchResult](t, c("trail", "search", "--slow-over", "900ms", "--phase", "execute", "--json"))
	if over.Total != 1 || over.Runs[0].Capsule != slow.Capsule || over.Phase != "execute" || over.SlowOverMS == nil || *over.SlowOverMS != 900 ||
		over.Runs[0].Timing != *slow.Timing {
		t.Fatalf("%+v", over)
	}
	// A bare number is milliseconds; the total is the default measure.
	if ms := decodeJSON[searchResult](t, c("trail", "search", "--slow-over", "900", "--json")); ms.Total != 1 || ms.Phase != "total" || *ms.SlowOverMS != 900 {
		t.Fatalf("%+v", ms)
	}
	anomalous := decodeJSON[searchResult](t, c("trail", "search", "--anomalous", "--query", "misspelled", "--json"))
	var flagged []string
	for _, run := range anomalous.Runs {
		if !run.Timing.Anomaly {
			t.Fatalf("not an anomaly: %+v", run.Timing)
		}
		flagged = append(flagged, run.Capsule)
	}
	if !strings.Contains(strings.Join(flagged, " "), slow.Capsule) || !anomalous.Anomalous {
		t.Fatalf("%v", flagged)
	}
	// Nothing that slow: an empty answer, exit 0.
	none := c("trail", "search", "--slow-over", "1h", "--json")
	if e := decodeJSON[searchResult](t, none); none.code != ExitOK || e.Total != 0 || e.Runs == nil || len(e.Runs) != 0 {
		t.Fatalf("%+v", none)
	}
	if h := c("trail", "search", "--slow-over", "1h"); h.code != ExitOK || h.stdout != "" || h.stderr != "trail search: no runs match\n" {
		t.Fatalf("%+v", h)
	}

	// For humans: one row per run with its phases, then the matching records.
	h := c("trail", "search", "--query", "misspelled", "--slow-over", "900ms", "--phase", "execute")
	if h.code != ExitOK || !strings.HasPrefix(h.stdout, "CAPSULE              STATE  TOTAL") || !strings.Contains(h.stdout, short(slow.Capsule)+"  PASS") ||
		!strings.Contains(h.stdout, "ANOMALY execute") || !strings.Contains(h.stdout, "decision  harness  the greeting is misspelled") ||
		strings.Contains(h.stdout, short(fast.Capsule)) {
		t.Fatalf("%+v", h)
	}
	noEscapes(t, h)

	// One trace on demand, fetched and verified from the store.
	sr := c("trail", "show", slow.Capsule, "--json")
	show := decodeJSON[showResult](t, sr)
	if sr.code != ExitOK || show.Schema != "chimera.trail.show/v1" || show.Capsule != slow.Capsule || !show.Pass || show.Timing == nil ||
		*show.Timing != *slow.Timing || *show.Scope != *slow.Scope || show.Total != len(show.Records) || show.Screened != 0 {
		t.Fatalf("%+v", sr)
	}
	kinds := map[string]int{}
	for _, e := range show.Records {
		kinds[e.Event+"/"+e.Step]++
	}
	for kind, want := range map[string]int{"prompt/lane": 0, "prompt/harness": 1, "tool/harness": 1, "decision/harness": 1, "artifact/harness": 1, "artifact/lane": 3, "phase/lane": 5, "verdict/verifier": 1, "start/lane": 1, "end/lane": 1, "verdict/": 0, "start/": 0, "end/": 0} {
		if kinds[kind] != want {
			t.Errorf("%s: %d records, want %d (%v)", kind, kinds[kind], want, kinds)
		}
	}
	tools := decodeJSON[showResult](t, c("trail", "show", slow.Capsule, "--kind", "tool", "--json"))
	if len(tools.Records) != 1 || tools.Records[0].Name != "grep" || tools.Total != show.Total || tools.Kind != "tool" {
		t.Fatalf("%+v", tools)
	}
	// The abbreviation a table printed resolves through the Ledger.
	ab := c("trail", "show", short(slow.Capsule))
	if ab.code != ExitOK || !strings.Contains(ab.stdout, "TIMING      ") || !strings.Contains(ab.stdout, "ANOMALY (execute)") ||
		!strings.Contains(ab.stdout, "tool      harness   tool grep grep -n helo greet.sh → 2:echo helo exit 0 · 3ms") ||
		!strings.Contains(ab.stdout, "phase     lane      phase execute ") {
		t.Fatalf("%+v", ab)
	}
	noEscapes(t, ab)

	// Usage errors attempt nothing.
	for _, args := range [][]string{
		{"trail", "search", "--slow-over", "soon"}, {"trail", "search", "--slow-over", "-5s"}, {"trail", "search", "--phase", "execute"},
		{"trail", "search", "--phase", "nap", "--slow-over", "1s"}, {"trail", "search", "--kind", "gossip"}, {"trail", "search", "--limit", "0"},
		{"trail", "search", "a", "b"}, {"trail", "search", "a", "--query", "b"}, {"trail", "search", "--query", "!!!"},
		{"trail", "show"}, {"trail", "show", "not-an-address"}, {"trail", "show", slow.Capsule, "--kind", "gossip"},
	} {
		if r := c(args...); r.code != ExitUsage || r.stdout != "" {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := c("trail", "show", "sha256:"+strings.Repeat("0", 64)); r.code != ExitError || !strings.Contains(r.stderr, "capsule not in store") {
		t.Fatalf("%+v", r)
	}
	if r := c("trail", "show", "000000"); r.code != ExitError || !strings.Contains(r.stderr, "no indexed trace has this address") {
		t.Fatalf("%+v", r)
	}
	// The range review is untouched by the new verbs.
	if r := c("trail", "search..show"); r.code != ExitUsage || !strings.HasPrefix(r.stderr, "chimera: trail: search..show: ") {
		t.Fatalf("%+v", r)
	}
}

// A secret a harness reports is stopped at the gate, before the trace is
// stored; and a Capsule that reached the store past an older gate is
// screened before its trace is indexed or shown. The value appears nowhere.
func TestM3_3_SecretsNeverReachTraceSearchOrShow(t *testing.T) {
	repo, cfg, state := traceFixture(t)
	c := func(args ...string) result { return run(t, repo, nil, append(args, "--config", cfg)...) }
	token := "ghp_" + strings.Repeat("a", 35) + "7"

	r := c("run", "--intent", "folio", "--lane", "leaky", "--json")
	if r.code != ExitError || !strings.Contains(r.stderr, "secret gate: 1 findings (rule forge-token)") || !strings.Contains(r.stderr, "nothing uploaded") {
		t.Fatalf("%+v", r)
	}
	assertNoTerm(t, r, token)
	store := objstore.NewDir(filepath.Join(state, "store"))
	if addrs, _ := capsule.List(context.Background(), store); len(addrs) != 0 {
		t.Fatalf("stored despite the gate: %v", addrs)
	}
	c("ledger", "rebuild")
	for _, q := range []string{"TOKEN", "env", token} {
		s := c("trail", "search", "--query", q, "--json")
		if res := decodeJSON[searchResult](t, s); res.Total != 0 {
			t.Fatalf("%q: %+v", q, s)
		}
		assertNoTerm(t, s, token)
	}

	// A Capsule written past the gate (an older gate, a narrower denylist).
	good := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "fast", "--json"))
	l, err := capsule.Get(context.Background(), store, capsule.Address(good.Capsule))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := l.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	transcript, _ := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	leaked, _ := json.Marshal(lane.Event{Seq: 99, Checkpoint: l.Manifest.Checkpoint, Event: "tool", Step: "harness", Name: "printenv", Output: "FORGE=" + token})
	writeFiles(t, dir, map[string]string{capsule.MemberTranscript: string(capsule.Zstd(append(transcript, append(leaked, '\n')...)))})
	addr, err := capsule.Pack(dir, capsule.Meta{Intent: l.Manifest.Intent, Checkpoint: l.Manifest.Checkpoint, Repo: l.Manifest.Repo, Lane: l.Manifest.Lane, Tags: []string{"ungated"}})
	if err != nil {
		t.Fatal(err)
	}
	packed, err := capsule.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range packed.Members {
		store.Put(context.Background(), addr.Key(name), data)
	}
	store.Put(context.Background(), addr.Key(capsule.ManifestName), packed.Raw)

	if r := c("ledger", "index"); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	for _, q := range []string{"printenv", token} {
		s := c("trail", "search", "--query", q)
		if s.code != ExitOK || s.stdout != "" {
			t.Fatalf("%q: %+v", q, s)
		}
		assertNoTerm(t, s, token)
	}
	screened := c("trail", "search", "--query", "screened", "--json")
	res := decodeJSON[searchResult](t, screened)
	if res.Total != 1 || res.Runs[0].Capsule != string(addr) || res.Runs[0].Screened != 1 || res.Runs[0].Hits[0].Snippet != "[screened: forge-token]" {
		t.Fatalf("%+v", screened)
	}
	assertNoTerm(t, screened, token)
	for _, extra := range [][]string{{"--json"}, {}} {
		s := c(append([]string{"trail", "show", string(addr)}, extra...)...)
		if s.code != ExitOK || !strings.Contains(s.stdout, "[screened: forge-token]") {
			t.Fatalf("%+v", s)
		}
		assertNoTerm(t, s, token)
	}
	if show := decodeJSON[showResult](t, c("trail", "show", string(addr), "--json")); show.Screened != 1 {
		t.Fatalf("screened=%d", show.Screened)
	}
	dump := c("ledger", "dump")
	if dump.code != ExitOK || !strings.Contains(dump.stdout, `"table":"trace_records"`) {
		t.Fatalf("dump: code %d", dump.code)
	}
	assertNoTerm(t, dump, token)
}

// Screening reads text as it reads, not as JSON encodes it, and covers a
// verifier's words as well as a harness's: a Capsule that reached the store
// past an older gate gives up neither through the index, the dump, a query,
// nor 'trail show'.
func TestM3_3_ScreeningCoversDecodedTextVerdictsAndEchoedArguments(t *testing.T) {
	repo, cfg, state := traceFixture(t)
	term := "hunter2&pepper<salt>" + genTerm(t) // a denylist term JSON would escape
	token := "ghp_" + strings.Repeat("c", 35) + "9"
	deny := filepath.Join(state, "denylist.txt")
	writeFiles(t, state, map[string]string{"denylist.txt": term + "\n"})
	env := map[string]string{"CHIMERA_TENANT_DENYLIST_FILE": deny}
	c := func(args ...string) result { return run(t, repo, env, append(args, "--config", cfg)...) }

	good := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "fast", "--json"))
	store := objstore.NewDir(filepath.Join(state, "store"))
	l, err := capsule.Get(context.Background(), store, capsule.Address(good.Capsule))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := l.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	transcript, _ := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	leaked, _ := json.Marshal(lane.Event{Seq: 98, Checkpoint: l.Manifest.Checkpoint, Event: "tool", Step: "harness", Name: "cat", Output: "password is " + term})
	verdicts, _ := json.Marshal([]capsule.Verdict{{ID: "[M3-3]", Criterion: "deploy succeeds", Pass: false, Evidence: "exit 1: TOKEN=" + token}})
	writeFiles(t, dir, map[string]string{capsule.MemberTranscript: string(capsule.Zstd(append(transcript, append(leaked, '\n')...))), capsule.MemberVerdicts: string(verdicts)})
	addr, err := capsule.Pack(dir, capsule.Meta{Intent: l.Manifest.Intent, Checkpoint: l.Manifest.Checkpoint, Repo: l.Manifest.Repo, Lane: l.Manifest.Lane, Tags: []string{"ungated"}})
	if err != nil {
		t.Fatal(err)
	}
	packed, err := capsule.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The gate of today would refuse it: the escaped term is read as decoded.
	if r := c("capsule", "push", dir); r.code != ExitError || !strings.Contains(r.stderr, "secret gate: 2 findings (rule denylist-term, forge-token)") {
		t.Fatalf("%+v", r)
	}
	for name, data := range packed.Members {
		store.Put(context.Background(), addr.Key(name), data)
	}
	store.Put(context.Background(), addr.Key(capsule.ManifestName), packed.Raw)
	if r := c("ledger", "index"); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	leaks := func(r result) {
		t.Helper()
		assertNoTerm(t, r, token)
		assertNoTerm(t, r, term)
		// Nor in the form JSON would give the term.
		assertNoTerm(t, r, strings.NewReplacer("&", `&`, "<", `<`, ">", `>`).Replace(term))
	}
	sj := c("trail", "show", string(addr), "--json")
	show := decodeJSON[showResult](t, sj)
	if sj.code != ExitOK || show.Screened != 2 || len(show.Verdicts) != 1 || show.Verdicts[0].Evidence != "[screened: forge-token]" || show.Verdicts[0].Pass {
		t.Fatalf("screened=%d verdicts=%+v", show.Screened, show.Verdicts)
	}
	leaks(sj)
	sh := c("trail", "show", string(addr))
	if sh.code != ExitOK || !strings.Contains(sh.stdout, "[screened: denylist-term]") {
		t.Fatalf("%+v", sh)
	}
	leaks(sh)
	for _, args := range [][]string{{"ledger", "dump"}, {"ledger", "query", "deploy", "--json"}, {"ledger", "query", "exit"}, {"trail", "search", "--query", "password", "--json"},
		{"trail", "search", "--query", "screened", "--json"}, {"preflight", "greet.sh", "--failure", "exit 1: TOKEN=" + token}} {
		r := c(args...)
		if r.code != ExitOK {
			t.Fatalf("%v: %+v", args, r)
		}
		leaks(r)
	}
	if d := c("ledger", "dump"); !strings.Contains(d.stdout, "[screened: forge-token]") || !strings.Contains(d.stdout, "[screened: denylist-term]") {
		t.Fatal("the dump does not say what was withheld")
	}
	// What a caller typed is not echoed back when it is secret-shaped.
	rj := c("trail", "search", "--repo", token, "--json")
	if res := decodeJSON[searchResult](t, rj); res.Repo != "[screened: forge-token]" || res.Total != 0 {
		t.Fatalf("%+v", rj)
	}
	leaks(rj)
	bad := c("trail", "show", token)
	if bad.code != ExitUsage || bad.stderr != "chimera: trail show: address: not a capsule address (want sha256:<64 hex> or an abbreviation of at least 6 hex); nothing fetched\n" {
		t.Fatalf("%+v", bad)
	}
}

// structuredAgent reports a tool call whose input and output are JSON objects,
// not strings, with a denylisted value holding backslashes deep inside the
// output: the transcript compacts the object into a string field and encodes
// it again, so one decoding still leaves the value escaped.
// The value is read from a file outside the repository ($1), JSON-escaped.
const structuredAgent = `#!/bin/sh
printf '{"kind":"tool","name":"vault","input":{"path":"kv/app"},"output":{"env":{"SECRET":"%s"},"ok":true},"exit":0}\n' "$(cat "$1")" >> "$CHIMERA_TRACE_FILE"
echo read
`

// Structured tool output is screened as decoded at every depth: a lane whose
// harness reports it is refused before storage, and a Capsule that holds it
// past an older gate gives it up neither to the index after a rebuild, nor to
// search, nor to 'trail show'.
func TestM3_3_StructuredToolOutputWithBackslashesIsScreenedRecursively(t *testing.T) {
	core := genTerm(t)
	term := `pa55\` + core + `\word` // a denylist canary holding backslashes
	escaped := strings.ReplaceAll(term, `\`, `\\`)
	repo := fixtureRepo(t, map[string]string{
		"greet.sh": "#!/bin/sh\necho helo\n", "verify/check.sh": greetVerifier, "agent.sh": tracingAgent,
		"struct.sh": structuredAgent, "PRODUCT.md": "# product\ngreeting must say hello\n", "DESIGN.md": "# design\n",
	})
	state := t.TempDir()
	deny := filepath.Join(state, "denylist.txt")
	writeFiles(t, state, map[string]string{"denylist.txt": term + "\n", "secret.json-escaped": escaped})
	cfg := writeConfig(t, `store:
  endpoint: file://`+filepath.Join(state, "store")+`
ledger:
  path: `+filepath.Join(state, "ledger.db")+`
harnesses:
  fast-agent: { command: ["sh", "agent.sh"], timeout: 30s }
  struct-agent: { command: ["sh", "struct.sh", "`+filepath.Join(state, "secret.json-escaped")+`"], timeout: 30s }
verifiers:
  default: { command: ["sh", "verify/check.sh"], timeout: 30s }
lanes:
  fast: { model: example-model, harness: fast-agent }
  structured: { model: example-model, harness: struct-agent }
`)
	env := map[string]string{"CHIMERA_TENANT_DENYLIST_FILE": deny}
	c := func(args ...string) result { return run(t, repo, env, append(args, "--config", cfg)...) }
	leaks := func(r result) {
		t.Helper()
		assertNoTerm(t, r, core) // the canary in any encoding: decoded, escaped once, or twice
	}
	store := objstore.NewDir(filepath.Join(state, "store"))

	// At push: the lane is refused before the first request.
	r := c("run", "--intent", "folio", "--lane", "structured", "--json")
	if r.code != ExitError || !strings.Contains(r.stderr, "secret gate") || !strings.Contains(r.stderr, "denylist-term") || !strings.Contains(r.stderr, "nothing uploaded") {
		t.Fatalf("%+v", r)
	}
	leaks(r)
	if addrs, _ := capsule.List(context.Background(), store); len(addrs) != 0 {
		t.Fatalf("stored despite the gate: %v", addrs)
	}

	// A Capsule written past an older gate, holding the record exactly as a
	// lane writes structured output: compact JSON in the output field.
	good := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "fast", "--json"))
	l, err := capsule.Get(context.Background(), store, capsule.Address(good.Capsule))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := l.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	transcript, _ := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	output := `{"env":{"SECRET":"` + escaped + `"},"ok":true}`
	leaked, _ := json.Marshal(lane.Event{Seq: 97, Checkpoint: l.Manifest.Checkpoint, Event: "tool", Step: "harness", Name: "vault", Input: `{"path":"kv/app"}`, Output: output})
	if strings.Contains(string(leaked), term) || strings.Contains(string(leaked), escaped) && !strings.Contains(string(leaked), `\\\\`) {
		t.Fatalf("the record does not hide the canary behind two encodings: %s", leaked)
	}
	writeFiles(t, dir, map[string]string{capsule.MemberTranscript: string(capsule.Zstd(append(transcript, append(leaked, '\n')...)))})
	addr, err := capsule.Pack(dir, capsule.Meta{Intent: l.Manifest.Intent, Checkpoint: l.Manifest.Checkpoint, Repo: l.Manifest.Repo, Lane: l.Manifest.Lane, Tags: []string{"ungated"}})
	if err != nil {
		t.Fatal(err)
	}
	packed, err := capsule.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := c("capsule", "push", dir); r.code != ExitError || !strings.Contains(r.stderr, "secret gate: 1 findings (rule denylist-term)") {
		t.Fatalf("%+v", r)
	}
	for name, data := range packed.Members {
		store.Put(context.Background(), addr.Key(name), data)
	}
	store.Put(context.Background(), addr.Key(capsule.ManifestName), packed.Raw)

	// On historical rebuild: scrubbed from the index, search, and show.
	if r := c("ledger", "rebuild"); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	for _, q := range []string{"vault", "SECRET", "pa55", "kv"} {
		s := c("trail", "search", "--query", q, "--json")
		if res := decodeJSON[searchResult](t, s); res.Total != 0 {
			t.Fatalf("%q found: %+v", q, s)
		}
		leaks(s)
	}
	s := c("trail", "search", "--query", "screened", "--json")
	res := decodeJSON[searchResult](t, s)
	if res.Total != 1 || res.Runs[0].Capsule != string(addr) || res.Runs[0].Screened != 1 || res.Runs[0].Hits[0].Snippet != "[screened: denylist-term]" {
		t.Fatalf("%+v", s)
	}
	leaks(s)
	sj := c("trail", "show", string(addr), "--json")
	if show := decodeJSON[showResult](t, sj); show.Screened != 1 {
		t.Fatalf("screened=%d", show.Screened)
	}
	leaks(sj)
	sh := c("trail", "show", string(addr))
	if sh.code != ExitOK || !strings.Contains(sh.stdout, "[screened: denylist-term]") {
		t.Fatalf("%+v", sh)
	}
	leaks(sh)
	for _, args := range [][]string{{"ledger", "dump"}, {"ledger", "query", "vault", "--json"}} {
		r := c(args...)
		if r.code != ExitOK {
			t.Fatalf("%v: %+v", args, r)
		}
		leaks(r)
	}
}

// End to end: 'bench --html' with a lane the secret gate refuses writes a
// report that names the missing proof and its reason and holds nothing the
// refused lane said; the clean lane's transcript is still there.
func TestM3_2_BenchHTMLNeverRendersAGateRefusedTrace(t *testing.T) {
	repo, cfg, _ := traceFixture(t)
	token := "ghp_" + strings.Repeat("a", 35) + "7"
	matrix := filepath.Join(t.TempDir(), "bench.yaml")
	writeFiles(t, filepath.Dir(matrix), map[string]string{"bench.yaml": `id: leak
k: 1
fixtures:
  - name: fix-greeting
    repo: ` + repo + `
    base_sha: HEAD
    task_brief: greet.sh must print hello
    verifier: default
axes:
  model: [example-model]
  harness: [fast-agent, leaky-agent]
`})
	html := filepath.Join(t.TempDir(), "report")
	r := run(t, repo, nil, "bench", "--matrix", matrix, "--html", html, "--config", cfg)
	if r.code != ExitError || !strings.Contains(r.stderr, "1 lanes produced no capsule") || !strings.Contains(r.stderr, "secret gate") {
		t.Fatalf("%+v", r)
	}
	assertNoTerm(t, r, token)
	page, err := os.ReadFile(filepath.Join(html, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if s := string(page); strings.Contains(s, "ghp_") || strings.Contains(s, "TOKEN=") || !strings.Contains(s, "secret gate") || !strings.Contains(s, "the greeting is misspelled") {
		t.Fatal("the report renders the refused lane's trace, or lost the clean one")
	}
}

// oversizedAgent reports a tool call whose structured output is far past the
// 16 KiB field bound: $2 bytes of padding, then the JSON-escaped denylist
// canary read from $1, then 17,000 more bytes in the same string. The lane
// keeps the first 16 KiB of the compact JSON and marks the cut, so what the
// transcript holds is a JSON prefix, not JSON.
const oversizedAgent = `#!/bin/sh
pad=$(head -c "$2" /dev/zero | tr '\0' x)
tail=$(head -c 17000 /dev/zero | tr '\0' y)
printf '{"kind":"tool","name":"vault","input":{"path":"kv/app"},"output":{"pad":"%s","env":{"SECRET":"%s %s"},"ok":true},"exit":0}\n' "$pad" "$(cat "$1")" "$tail" >> "$CHIMERA_TRACE_FILE"
echo read
`

// Structured tool output cut at the field bound is screened in what was kept:
// a canary behind backslash escapes at the start of the retained prefix, deep
// inside it, or in a string the cut runs through is refused at push with
// nothing stored; and a Capsule that holds such a cut record past an older
// gate gives it up neither to the index after a rebuild, nor to search, nor
// to 'trail show', nor to 'ledger dump'.
func TestM3_3_OversizedStructuredToolOutputIsScreenedInTheRetainedPrefix(t *testing.T) {
	core := genTerm(t)
	term := `pa55\` + core + `\word` // a denylist canary holding backslashes
	escaped := strings.ReplaceAll(term, `\`, `\\`)
	// The padding that puts the canary's last byte just inside the 16 KiB
	// kept: the string holding it runs on across the cut.
	straddle := 16<<10 - len(`{"pad":"","env":{"SECRET":"`) - len(escaped) - 8
	repo := fixtureRepo(t, map[string]string{
		"greet.sh": "#!/bin/sh\necho helo\n", "verify/check.sh": greetVerifier, "agent.sh": tracingAgent,
		"big.sh": oversizedAgent, "PRODUCT.md": "# product\ngreeting must say hello\n", "DESIGN.md": "# design\n",
	})
	state := t.TempDir()
	deny := filepath.Join(state, "denylist.txt")
	secret := filepath.Join(state, "secret.json-escaped")
	writeFiles(t, state, map[string]string{"denylist.txt": term + "\n", "secret.json-escaped": escaped})
	cfg := writeConfig(t, `store:
  endpoint: file://`+filepath.Join(state, "store")+`
ledger:
  path: `+filepath.Join(state, "ledger.db")+`
harnesses:
  fast-agent: { command: ["sh", "agent.sh"], timeout: 30s }
  first: { command: ["sh", "big.sh", "`+secret+`", "0"], timeout: 30s }
  deep: { command: ["sh", "big.sh", "`+secret+`", "8000"], timeout: 30s }
  straddle: { command: ["sh", "big.sh", "`+secret+`", "`+strconv.Itoa(straddle)+`"], timeout: 30s }
verifiers:
  default: { command: ["sh", "verify/check.sh"], timeout: 30s }
lanes:
  fast: { model: example-model, harness: fast-agent }
  first: { model: example-model, harness: first }
  deep: { model: example-model, harness: deep }
  straddle: { model: example-model, harness: straddle }
`)
	env := map[string]string{"CHIMERA_TENANT_DENYLIST_FILE": deny}
	c := func(args ...string) result { return run(t, repo, env, append(args, "--config", cfg)...) }
	leaks := func(r result) {
		t.Helper()
		assertNoTerm(t, r, core)
	}
	store := objstore.NewDir(filepath.Join(state, "store"))
	stored := func() int {
		t.Helper()
		addrs, err := capsule.List(context.Background(), store)
		if err != nil {
			t.Fatal(err)
		}
		return len(addrs)
	}

	// At push: every placement of the canary in the kept prefix is refused
	// before the first request.
	for _, name := range []string{"first", "deep", "straddle"} {
		r := c("run", "--intent", "folio", "--lane", name, "--json")
		if r.code != ExitError || !strings.Contains(r.stderr, "secret gate") || !strings.Contains(r.stderr, "denylist-term") || !strings.Contains(r.stderr, "nothing uploaded") {
			t.Fatalf("%s: %+v", name, r)
		}
		leaks(r)
		if n := stored(); n != 0 {
			t.Fatalf("%s: %d objects stored despite the gate", name, n)
		}
	}

	// A Capsule written past an older gate, holding the record exactly as a
	// lane writes oversized structured output: the compact JSON cut at 16 KiB
	// and marked, in the output field.
	good := decodeJSON[runResult](t, c("run", "--intent", "folio", "--lane", "fast", "--json"))
	l, err := capsule.Get(context.Background(), store, capsule.Address(good.Capsule))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := l.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	transcript, _ := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	full := `{"env":{"SECRET":"` + escaped + `"},"pad":"` + strings.Repeat("y", 17000) + `"}`
	cut := full[:16<<10]
	output := fmt.Sprintf("%s…[%d more bytes]", cut, len(full)-len(cut))
	if json.Valid([]byte(output)) {
		t.Fatal("the cut record is valid JSON; it must be a prefix")
	}
	leaked, _ := json.Marshal(lane.Event{Seq: 97, Checkpoint: l.Manifest.Checkpoint, Event: "tool", Step: "harness", Name: "vault", Input: `{"path":"kv/app"}`, Output: output})
	if strings.Contains(string(leaked), term) {
		t.Fatalf("the record does not hide the canary behind two encodings")
	}
	writeFiles(t, dir, map[string]string{capsule.MemberTranscript: string(capsule.Zstd(append(transcript, append(leaked, '\n')...)))})
	addr, err := capsule.Pack(dir, capsule.Meta{Intent: l.Manifest.Intent, Checkpoint: l.Manifest.Checkpoint, Repo: l.Manifest.Repo, Lane: l.Manifest.Lane, Tags: []string{"ungated"}})
	if err != nil {
		t.Fatal(err)
	}
	packed, err := capsule.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := stored()
	if r := c("capsule", "push", dir); r.code != ExitError || !strings.Contains(r.stderr, "secret gate: 1 findings (rule denylist-term)") {
		t.Fatalf("%+v", r)
	}
	if n := stored(); n != before {
		t.Fatalf("push stored %d objects despite the gate", n-before)
	}
	for name, data := range packed.Members {
		store.Put(context.Background(), addr.Key(name), data)
	}
	store.Put(context.Background(), addr.Key(capsule.ManifestName), packed.Raw)

	// On historical rebuild: scrubbed from the index, search, and show.
	if r := c("ledger", "rebuild"); r.code != ExitOK {
		t.Fatalf("%+v", r)
	}
	for _, q := range []string{"vault", "SECRET", "pa55", "kv", "yyyy"} {
		s := c("trail", "search", "--query", q, "--json")
		if res := decodeJSON[searchResult](t, s); res.Total != 0 {
			t.Fatalf("%q found: %+v", q, s)
		}
		leaks(s)
	}
	s := c("trail", "search", "--query", "screened", "--json")
	res := decodeJSON[searchResult](t, s)
	if res.Total != 1 || res.Runs[0].Capsule != string(addr) || res.Runs[0].Screened != 1 || res.Runs[0].Hits[0].Snippet != "[screened: denylist-term]" {
		t.Fatalf("%+v", s)
	}
	leaks(s)
	sj := c("trail", "show", string(addr), "--kind", "tool", "--json")
	show := decodeJSON[showResult](t, sj)
	if show.Screened != 1 {
		t.Fatalf("screened=%d", show.Screened)
	}
	for _, ev := range show.Records {
		if ev.Seq == 97 && (ev.Output != "" || ev.Name != "") {
			t.Fatalf("the cut record is shown: %+v", ev)
		}
	}
	leaks(sj)
	sh := c("trail", "show", string(addr))
	if sh.code != ExitOK || !strings.Contains(sh.stdout, "[screened: denylist-term]") {
		t.Fatalf("%+v", sh)
	}
	leaks(sh)
	for _, args := range [][]string{{"ledger", "dump"}, {"ledger", "query", "vault", "--json"}} {
		r := c(args...)
		if r.code != ExitOK {
			t.Fatalf("%v: %+v", args, r)
		}
		leaks(r)
	}
}
