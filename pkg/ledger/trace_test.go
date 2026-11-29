package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/objstore"
	"chimera/pkg/secretscan"
)

type traceSpec struct {
	seq     int
	repo    string
	events  []lane.Event
	timing  *capsule.Timing
	scope   capsule.Scope
	pass    bool
	started time.Time
	// ungated writes the Capsule straight into the store, as a writer with
	// an older or narrower gate would have.
	ungated bool
}

func ms(v int64) *int64 { return &v }

// pushTrace seals a Capsule holding a transcript, verdicts, and metrics.
func pushTrace(t *testing.T, store objstore.Store, s traceSpec) capsule.Address {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	ckpt, err := capsule.NewCheckpoint(time.UnixMilli(1700000000000 + int64(s.seq)))
	if err != nil {
		t.Fatal(err)
	}
	var transcript bytes.Buffer
	for i, e := range s.events {
		e.Seq, e.Checkpoint = i+1, ckpt
		raw, _ := json.Marshal(e)
		transcript.Write(append(raw, '\n'))
	}
	if err := writeFile(dir, capsule.MemberTranscript, capsule.Zstd(transcript.Bytes())); err != nil {
		t.Fatal(err)
	}
	verdicts, _ := json.Marshal([]capsule.Verdict{{ID: "[M3-3]", Criterion: "the work is done", Pass: s.pass}})
	write(t, dir, capsule.MemberVerdicts, string(verdicts))
	metrics := capsule.Metrics{Timing: s.timing, Scope: &s.scope}
	if s.timing != nil {
		metrics.WallMS = s.timing.TotalMS - s.timing.QueuedMS
	} else {
		metrics.WallMS, metrics.Scope = 4200, nil
	}
	raw, _ := json.Marshal(metrics)
	write(t, dir, capsule.MemberMetrics, string(raw))
	if s.repo == "" {
		s.repo = "acme/widget"
	}
	if s.started.IsZero() {
		s.started = time.Date(2026, 11, 26, 19, 0, s.seq, 0, time.UTC)
	}
	if _, err := capsule.Pack(dir, capsule.Meta{Intent: testIntent, Checkpoint: ckpt, Repo: s.repo, StartedAt: s.started, EndedAt: s.started.Add(time.Minute),
		Lane: capsule.LaneConfig{Model: "example-model", Harness: "example-agent", Runner: "local"}, Tags: []string{"lane:default"}}); err != nil {
		t.Fatal(err)
	}
	if !s.ungated {
		res, err := capsule.Push(ctx, store, dir, secretscan.New(nil))
		if err != nil {
			t.Fatal(err)
		}
		return res.Address
	}
	l, err := capsule.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range l.Members {
		if _, err := store.Put(ctx, l.Address.Key(name), data); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Put(ctx, l.Address.Key(capsule.ManifestName), l.Raw); err != nil {
		t.Fatal(err)
	}
	return l.Address
}

func writeFile(dir, name string, data []byte) error {
	return writeBytes(filepath.Join(dir, name), data)
}

func judged(queued, boot, execute, verify, collect int64, scope capsule.Scope) *capsule.Timing {
	t := capsule.Timing{QueuedMS: queued, BootMS: boot, ExecuteMS: execute, VerifyMS: verify, CollectMS: collect}.Judge(scope, 60000, 1000)
	return &t
}

// corpus is three timed runs and one sealed before phases were measured.
func corpus(t *testing.T, store objstore.Store) (fast, slow, waited, old capsule.Address) {
	t.Helper()
	fast = pushTrace(t, store, traceSpec{seq: 1, pass: true, scope: capsule.Scope{Files: 1, Lines: 4},
		timing: judged(0, 2000, 30000, 5000, 500, capsule.Scope{Files: 1, Lines: 4}),
		events: []lane.Event{
			{Event: "start"},
			{Event: "prompt", Step: "lane", Body: "Fix the retry loop in the uploader."},
			{Event: "tool", Step: "harness", Name: "grep", Input: "grep -rn backoff pkg/", Output: "pkg/upload.go:41: backoff := time.Second"},
			{Event: "decision", Step: "harness", Body: "cap the backoff at thirty seconds"},
			{Event: "artifact", Step: "lane", Path: "diff.patch", SHA256: strings.Repeat("a", 64), Size: ms(120)},
			{Event: "verdict", ID: "[M3-3]", Criterion: "the work is done"},
			{Event: "phase", Step: "lane", Name: "execute", WallMS: ms(30000)},
			{Event: "end"},
		}})
	slow = pushTrace(t, store, traceSpec{seq: 2, pass: false, scope: capsule.Scope{Files: 1, Lines: 2},
		timing: judged(1000, 3000, 900000, 20000, 1000, capsule.Scope{Files: 1, Lines: 2}),
		events: []lane.Event{
			{Event: "start"},
			{Event: "prompt", Step: "lane", Body: "Rename the flag."},
			{Event: "tool", Step: "harness", Name: "bash", Input: "go test ./...", Output: "panic: test timed out after 10m0s"},
			{Event: "tool", Step: "harness", Name: "bash", Input: "go test ./... -run TestUpload", Output: "context deadline exceeded: upload timed out"},
			{Event: "output", Step: "harness", Line: "retrying after the upload timed out"},
			{Event: "decision", Step: "harness", Body: "give up on the flaky upload test"},
			{Event: "end"},
		}})
	waited = pushTrace(t, store, traceSpec{seq: 3, pass: true, repo: "acme/gadget", scope: capsule.Scope{Files: 2, Lines: 30},
		timing: judged(400000, 1000, 20000, 3000, 500, capsule.Scope{Files: 2, Lines: 30}),
		events: []lane.Event{
			{Event: "start"},
			{Event: "decision", Step: "harness", Body: "split the parser in two"},
			{Event: "end"},
		}})
	old = pushTrace(t, store, traceSpec{seq: 4, pass: true,
		events: []lane.Event{
			{Event: "start"},
			{Event: "output", Step: "harness", Line: "ported the uploader"},
			{Event: "end"},
		}})
	return
}

func searchTraces(t *testing.T, l *Ledger, q TraceQuery) *TraceResult {
	t.Helper()
	res, err := l.SearchTraces(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func addrs(res *TraceResult) []string {
	out := []string{}
	for _, r := range res.Runs {
		out = append(out, r.Capsule)
	}
	return out
}

func same(got []string, want ...capsule.Address) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != string(want[i]) {
			return false
		}
	}
	return true
}

func TestM3_3_TraceSearchFindsRunsByWhatTheirTracesSay(t *testing.T) {
	store := objstore.NewDir(t.TempDir())
	fast, slow, waited, old := corpus(t, store)
	l := open(t, Source{Store: store})

	// Every word must appear in one record; the hit says which record.
	res := searchTraces(t, l, TraceQuery{Text: "upload timed out", SlowOver: -1})
	if res.Total != 1 || !same(addrs(res), slow) {
		t.Fatalf("%+v", res)
	}
	run := res.Runs[0]
	if run.Matches != 2 || len(run.Hits) != 2 || run.Hits[0].Seq != 4 || run.Hits[0].Kind != "tool" || run.Hits[0].Step != "harness" ||
		!strings.Contains(run.Hits[0].Snippet, "upload timed out") || run.Hits[1].Kind != "output" {
		t.Fatalf("%+v", run)
	}
	// The run comes with its wall clock, so one query answers "what, and how long".
	if !run.Timed || run.Timing.ExecuteMS != 900000 || run.Timing.TotalMS != 925000 || !run.Timing.Anomaly || run.Pass || run.Repo != "acme/widget" ||
		run.Scope != (capsule.Scope{Files: 1, Lines: 2}) || run.Model != "example-model" || run.Records != 7 {
		t.Fatalf("%+v", run.Trace)
	}
	// Words in different records of one run do not make a match.
	if res := searchTraces(t, l, TraceQuery{Text: "rename flaky", SlowOver: -1}); res.Total != 0 || len(res.Runs) != 0 {
		t.Fatalf("%+v", res)
	}
	// Newest first when the search is not about time.
	if res := searchTraces(t, l, TraceQuery{Text: "uploader", SlowOver: -1}); !same(addrs(res), old, fast) {
		t.Fatalf("%v", addrs(res))
	}
	// Narrowed to a kind: prompts, tool calls, decisions, artifacts.
	if res := searchTraces(t, l, TraceQuery{Text: "uploader", Kind: "prompt", SlowOver: -1}); !same(addrs(res), fast) || res.Runs[0].Hits[0].Kind != "prompt" {
		t.Fatalf("%+v", res)
	}
	if res := searchTraces(t, l, TraceQuery{Text: "backoff", Kind: "tool", SlowOver: -1}); !same(addrs(res), fast) || res.Runs[0].Hits[0].Seq != 3 {
		t.Fatalf("%+v", res)
	}
	if res := searchTraces(t, l, TraceQuery{Kind: "decision", SlowOver: -1}); res.Total != 3 || !same(addrs(res), waited, slow, fast) {
		t.Fatalf("%v", addrs(res))
	}
	if res := searchTraces(t, l, TraceQuery{Text: "diff.patch", Kind: "artifact", SlowOver: -1}); !same(addrs(res), fast) {
		t.Fatalf("%v", addrs(res))
	}
	// A long record is cut to a window around what was asked for.
	long := pushTrace(t, store, traceSpec{seq: 9, pass: true, timing: judged(0, 1, 1, 1, 1, capsule.Scope{}),
		events: []lane.Event{{Event: "output", Step: "harness", Line: strings.Repeat("filler ", 60) + "needle in the haystack " + strings.Repeat("filler ", 60)}}})
	if _, err := l.Index(context.Background(), Source{Store: store}); err != nil {
		t.Fatal(err)
	}
	cut := searchTraces(t, l, TraceQuery{Text: "needle", SlowOver: -1})
	if !same(addrs(cut), long) || !strings.Contains(cut.Runs[0].Hits[0].Snippet, "needle in the haystack") || len([]rune(cut.Runs[0].Hits[0].Snippet)) > maxTraceSnippet {
		t.Fatalf("%+v", cut.Runs)
	}
	// Bookkeeping records (start, phase, end) are not searchable text.
	if res := searchTraces(t, l, TraceQuery{Text: "phase", SlowOver: -1}); res.Total != 0 {
		t.Fatalf("%+v", res)
	}
	if res := searchTraces(t, l, TraceQuery{Repo: "acme/gadget", SlowOver: -1}); !same(addrs(res), waited) {
		t.Fatalf("%v", addrs(res))
	}
	// No conditions lists every run, newest first, without hits.
	all := searchTraces(t, l, TraceQuery{SlowOver: -1})
	if all.Total != 5 || !same(addrs(all), long, old, waited, slow, fast) || len(all.Runs[0].Hits) != 0 {
		t.Fatalf("%v", addrs(all))
	}
	// The answer is bounded however much history there is: Limit runs, Hits
	// snippets each; Total and Matches still say how much there was.
	bounded := searchTraces(t, l, TraceQuery{Text: "the", SlowOver: -1, Limit: 1, Hits: 1})
	if bounded.Total < 2 || len(bounded.Runs) != 1 || len(bounded.Runs[0].Hits) != 1 {
		t.Fatalf("%+v", bounded)
	}
	if one := searchTraces(t, l, TraceQuery{Text: "timed out", SlowOver: -1, Hits: 1}); one.Runs[0].Matches != 3 || len(one.Runs[0].Hits) != 1 {
		t.Fatalf("%+v", one.Runs[0])
	}
	for _, bad := range []TraceQuery{{Text: "!!!", SlowOver: -1}, {Kind: "gossip", SlowOver: -1}, {Phase: "nap", SlowOver: 1}} {
		if _, err := l.SearchTraces(context.Background(), bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestM3_3_SlowOverAndAnomalousFindRunsByWhereTheirWallClockWent(t *testing.T) {
	store := objstore.NewDir(t.TempDir())
	fast, slow, waited, old := corpus(t, store)
	l := open(t, Source{Store: store})

	// Slowest first. The untimed run still has a total: its wall time.
	res := searchTraces(t, l, TraceQuery{SlowOver: 4000})
	if res.Total != 4 || !same(addrs(res), slow, waited, fast, old) {
		t.Fatalf("%v", addrs(res))
	}
	if last := res.Runs[3]; last.Timed || last.Timing.TotalMS != 4200 || last.Timing.ExecuteMS != 0 {
		t.Fatalf("%+v", last.Trace)
	}
	// The bound is strict.
	if res := searchTraces(t, l, TraceQuery{SlowOver: 37500}); !same(addrs(res), slow, waited) {
		t.Fatalf("%v", addrs(res))
	}
	if res := searchTraces(t, l, TraceQuery{SlowOver: 925000}); res.Total != 0 {
		t.Fatalf("%v", addrs(res))
	}
	// By phase: who waited longest, who executed longest. A run without
	// measured phases is never a match for one.
	if res := searchTraces(t, l, TraceQuery{SlowOver: 500, Phase: "queued"}); !same(addrs(res), waited, slow) {
		t.Fatalf("%v", addrs(res))
	}
	if res := searchTraces(t, l, TraceQuery{SlowOver: 25000, Phase: "execute"}); !same(addrs(res), slow, fast) {
		t.Fatalf("%v", addrs(res))
	}
	if res := searchTraces(t, l, TraceQuery{SlowOver: 0, Phase: "boot"}); res.Total != 3 {
		t.Fatalf("%v", addrs(res))
	}
	// Anomalous: wall time beyond what the scope allows (60s + 1s per line).
	res = searchTraces(t, l, TraceQuery{SlowOver: -1, Anomalous: true})
	if res.Total != 2 || !same(addrs(res), slow, waited) {
		t.Fatalf("%v", addrs(res))
	}
	if s, w := res.Runs[0].Timing, res.Runs[1].Timing; s.Dominant != "execute" || s.BudgetMS != 62000 || w.Dominant != "queued" || w.BudgetMS != 90000 {
		t.Fatalf("slow %+v waited %+v", s, w)
	}
	// Conditions combine: the anomalous run whose trace mentions a timeout.
	both := searchTraces(t, l, TraceQuery{Text: "timed out", SlowOver: 60000, Anomalous: true})
	if !same(addrs(both), slow) || both.Runs[0].Matches != 3 {
		t.Fatalf("%+v", both)
	}
	if res := searchTraces(t, l, TraceQuery{Text: "parser", SlowOver: -1, Anomalous: true, Repo: "acme/widget"}); res.Total != 0 {
		t.Fatalf("%v", addrs(res))
	}
	_ = fast
}

// The trace index is screened before storage: a Capsule already in the store
// whose transcript holds a secret (written by a gate that did not know it)
// is indexed with the record's text withheld. The index, its dump, and every
// search answer hold the rule ID and never the value.
func TestM3_3_SecretsAreScreenedBeforeTraceStorage(t *testing.T) {
	ctx := context.Background()
	store := objstore.NewDir(t.TempDir())
	token := "ghp_" + strings.Repeat("a1B2c3", 6)
	term := "acme-internal-codename"
	addr := pushTrace(t, store, traceSpec{seq: 1, pass: true, ungated: true, scope: capsule.Scope{Files: 1, Lines: 1},
		timing: judged(0, 100, 200, 100, 0, capsule.Scope{Files: 1, Lines: 1}),
		events: []lane.Event{
			{Event: "start"},
			{Event: "tool", Step: "harness", Name: "env", Input: "printenv", Output: "FORGE_TOKEN=" + token},
			{Event: "decision", Step: "harness", Body: "ship it to " + term + " first"},
			{Event: "output", Step: "harness", Line: "nothing secret on this line"},
			{Event: "end"},
		}})
	gate := secretscan.New([]secretscan.Term{{Value: term, Rule: secretscan.RuleDenylistTerm}})
	l := open(t, Source{Store: store, Gate: gate})

	var dump bytes.Buffer
	if err := l.Dump(ctx, &dump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump.String(), token) || strings.Contains(dump.String(), term) {
		t.Fatal("the index holds the secret")
	}
	if !strings.Contains(dump.String(), "[screened: forge-token]") || !strings.Contains(dump.String(), "[screened: denylist-term]") {
		t.Fatalf("screening is not recorded:\n%s", dump.String())
	}
	traces, err := l.Traces(ctx)
	if err != nil || len(traces) != 1 || traces[0].Records != 5 || traces[0].Screened != 2 {
		t.Fatalf("%+v %v", traces, err)
	}
	// Neither the value nor words beside it find the record.
	for _, q := range []string{token, "printenv", term, "codename", "ship"} {
		res := searchTraces(t, l, TraceQuery{Text: q, SlowOver: -1})
		if res.Total != 0 {
			t.Fatalf("%q found %+v", q, res.Runs)
		}
	}
	// The rest of the trace is searchable, and what was withheld is findable as such.
	if res := searchTraces(t, l, TraceQuery{Text: "nothing secret", SlowOver: -1}); !same(addrs(res), addr) {
		t.Fatalf("%+v", res)
	}
	res := searchTraces(t, l, TraceQuery{Text: "screened", SlowOver: -1})
	raw, _ := json.Marshal(res)
	if res.Total != 1 || res.Runs[0].Matches != 2 || strings.Contains(string(raw), token) || strings.Contains(string(raw), term) {
		t.Fatalf("%s", raw)
	}
	// The built-in rules screen even when no gate is passed.
	bare := open(t, Source{Store: store})
	dump.Reset()
	if err := bare.Dump(ctx, &dump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump.String(), token) || !strings.Contains(dump.String(), "[screened: forge-token]") {
		t.Fatal("the built-in rules did not screen the index")
	}
}

func TestM3_3_TracesAreDerivedAndRebuildEqualsIncrementalIndex(t *testing.T) {
	ctx := context.Background()
	store := objstore.NewDir(t.TempDir())
	corpus(t, store)
	inc, err := Open(ctx, filepath.Join(t.TempDir(), "incremental.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer inc.Close()
	st, err := inc.Index(ctx, Source{Store: store})
	if err != nil || st.TraceCount != 4 || st.Capsules != 4 {
		t.Fatalf("%+v %v", st, err)
	}
	// A fifth run arrives; indexing again adds exactly its rows.
	pushTrace(t, store, traceSpec{seq: 5, pass: true, timing: judged(0, 1, 2, 3, 4, capsule.Scope{}),
		events: []lane.Event{{Event: "start"}, {Event: "note", Step: "harness", Body: "a late arrival"}, {Event: "end"}}})
	if st, err = inc.Index(ctx, Source{Store: store}); err != nil || st.TraceCount != 5 || st.Capsules != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	rebuilt := open(t, Source{Store: store})
	if a, b := dumpSHA(t, inc), dumpSHA(t, rebuilt); a != b {
		t.Fatalf("incremental %s != rebuilt %s", a, b)
	}
	var dump bytes.Buffer
	rebuilt.Dump(ctx, &dump)
	if n := strings.Count(dump.String(), `"table":"traces"`); n != 5 {
		t.Fatalf("%d trace rows in the dump", n)
	}
	if !strings.Contains(dump.String(), `"table":"trace_records"`) || !strings.Contains(dump.String(), "a late arrival") {
		t.Fatal("trace records are not in the dump")
	}
	// The dump is a stream of objects, each with its schema (DESIGN.md §1.2),
	// and every trace record is a row, bookkeeping included (PRODUCT.md §2.3).
	records := 0
	for _, line := range strings.Split(strings.TrimSpace(dump.String()), "\n") {
		var row struct{ Schema, Table string }
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.Schema != DumpSchema || row.Table == "" {
			t.Fatalf("dump line %q: %+v %v", line, row, err)
		}
		if row.Table == "trace_records" {
			records++
		}
	}
	traces, err := rebuilt.Traces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, tr := range traces {
		want += tr.Records
	}
	if late := traces[len(traces)-1]; records != want || want == 0 {
		t.Fatalf("%d trace_records rows, %d records (%+v)", records, want, late)
	}
	status, err := rebuilt.Status(ctx)
	if err != nil || status.Traces != 5 {
		t.Fatalf("%+v %v", status, err)
	}
	if got, err := rebuilt.TracesByPrefix(ctx, "zz"); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	all, _ := rebuilt.Traces(ctx)
	if got, err := rebuilt.TracesByPrefix(ctx, all[0].Capsule[7:19]); err != nil || len(got) != 1 || got[0] != all[0].Capsule {
		t.Fatalf("%v %v", got, err)
	}
}

// A database written before traces existed is not migrated: the Ledger is
// derived, so the answer is to rebuild it.
func TestM3_3_OlderLedgerSchemaAsksForARebuild(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ledger.db")
	l, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.ExecContext(ctx, "PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := Open(ctx, path); err == nil || !strings.Contains(err.Error(), "run 'chimera ledger rebuild'") {
		t.Fatalf("%v", err)
	}
	re, _, err := Rebuild(ctx, path, Source{Store: objstore.NewDir(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	re.Close()
}
