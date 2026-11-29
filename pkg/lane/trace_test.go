package lane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera/pkg/capsule"
)

// scripted is a clock that advances by the next step on every reading, so a
// test knows every boundary a lane measures.
func scripted(steps ...time.Duration) func() time.Time {
	now := time.Date(2026, 11, 26, 19, 0, 0, 0, time.UTC)
	i := 0
	return func() time.Time {
		if i < len(steps) {
			now = now.Add(steps[i])
		}
		i++
		return now
	}
}

// tracingHarness fixes the typo and reports what it did in the trace file.
var tracingHarness = Command{Timeout: 20 * time.Second, Argv: []string{"sh", "-c", `
printf '%s\n' '{"kind":"prompt","text":"system: you fix shell scripts"}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"tool","name":"grep","input":"grep -n helo greet.sh","output":"2:echo helo","exit":0,"wall_ms":7}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"decision","text":"the greeting is misspelled"}' >> "$CHIMERA_TRACE_FILE"
sed -i.bak s/helo/hello/ greet.sh && rm greet.sh.bak
printf '%s\n' '{"kind":"tool","name":"edit","input":{"file":"greet.sh","with":"hello"},"output":["1 replacement"]}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"artifact","path":"greet.sh","text":"fixed greeting"}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' 'this line is not json' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"musing","text":"an unknown kind"}' >> "$CHIMERA_TRACE_FILE"
echo fixed`}}

func TestM3_2_LaneRecordsPromptToolCallsDecisionsArtifactsAndPhases(t *testing.T) {
	dir, base := fixture(t)
	c := cell(dir, base, "tracing-agent", tracingHarness)
	c.Lane.Prompt = "You are a careful engineer."
	spec := Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base, Lane: c.Lane, Brief: c.Fixture.Brief,
		Harness: c.Harness, Verifier: c.Fixture.Verifier,
		// The clock is read at five boundaries: start, booted, executed,
		// verified, ended. The work was requested 700ms before the start.
		Now:    scripted(0, 300*time.Millisecond, 4*time.Second, 500*time.Millisecond, 200*time.Millisecond),
		Budget: Budget{Base: 3 * time.Second, PerLine: time.Second},
	}
	spec.QueuedAt = time.Date(2026, 11, 26, 19, 0, 0, 0, time.UTC).Add(-700 * time.Millisecond)
	res, err := Execute(context.Background(), Local{}, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed() {
		t.Fatalf("verdicts: %+v", res.Verdicts)
	}

	// Timing: exact, and the phases sum to the total.
	tm := res.Metrics.Timing
	if tm == nil || res.Metrics.Scope == nil {
		t.Fatalf("metrics: %+v", res.Metrics)
	}
	want := capsule.Timing{QueuedMS: 700, BootMS: 300, ExecuteMS: 4000, VerifyMS: 500, CollectMS: 200, TotalMS: 5700,
		BudgetMS: 3000 + 2*1000, Anomaly: true, Dominant: "execute"}
	if *tm != want {
		t.Fatalf("timing\n got %+v\nwant %+v", *tm, want)
	}
	if *res.Metrics.Scope != (capsule.Scope{Files: 1, Lines: 2}) || res.Metrics.WallMS != 5000 {
		t.Fatalf("scope %+v wall %d", *res.Metrics.Scope, res.Metrics.WallMS)
	}
	// The same numbers are what the sealed Capsule holds.
	l, err := capsule.Load(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	sealed, ok := l.Metrics()
	if !ok || sealed.Timing == nil || *sealed.Timing != want {
		t.Fatalf("sealed metrics: %+v", sealed)
	}

	// The transcript, in order: what was asked, what the harness says it did,
	// what the lane sealed, where the time went.
	raw, err := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("transcript line is not JSON: %q", line)
		}
		events = append(events, e)
	}
	find := func(kind, step string) []Event {
		var out []Event
		for _, e := range events {
			if e.Event == kind && e.Step == step {
				out = append(out, e)
			}
		}
		return out
	}
	if p := find("prompt", "lane"); len(p) != 1 || p[0].Body != "You are a careful engineer.\n\ngreet.sh must print hello" {
		t.Fatalf("lane prompt: %+v", p)
	}
	if p := find("prompt", "harness"); len(p) != 1 || p[0].Body != "system: you fix shell scripts" {
		t.Fatalf("harness prompt: %+v", p)
	}
	tools := find("tool", "harness")
	if len(tools) != 2 || tools[0].Name != "grep" || tools[0].Input != "grep -n helo greet.sh" || tools[0].Output != "2:echo helo" ||
		tools[0].Exit == nil || *tools[0].Exit != 0 || tools[0].WallMS == nil || *tools[0].WallMS != 7 {
		t.Fatalf("tools: %+v", tools)
	}
	// Structured input and output are kept as compact JSON.
	if tools[1].Input != `{"file":"greet.sh","with":"hello"}` || tools[1].Output != `["1 replacement"]` {
		t.Fatalf("structured tool call: %+v", tools[1])
	}
	if d := find("decision", "harness"); len(d) != 1 || d[0].Body != "the greeting is misspelled" {
		t.Fatalf("decision: %+v", d)
	}
	if a := find("artifact", "harness"); len(a) != 1 || a[0].Path != "greet.sh" || a[0].SHA256 != "" {
		t.Fatalf("reported artifact: %+v", a)
	}
	// An unknown kind is kept as a note that names it; a malformed line is said.
	notes := append(find("note", "harness"), find("note", "lane")...)
	if len(notes) != 2 || notes[0].Name != "musing" || !strings.Contains(notes[1].Body, "1 lines of trace.jsonl from the harness are not JSON records") {
		t.Fatalf("notes: %+v", notes)
	}
	// Artifacts the lane sealed carry their hash and size.
	sealedArtifacts := find("artifact", "lane")
	if len(sealedArtifacts) != 3 || sealedArtifacts[0].Path != capsule.MemberDiff || len(sealedArtifacts[0].SHA256) != 64 ||
		sealedArtifacts[0].Size == nil || *sealedArtifacts[0].Size != int64(len(l.Members[capsule.MemberDiff])) {
		t.Fatalf("sealed artifacts: %+v", sealedArtifacts)
	}
	phases := find("phase", "lane")
	if len(phases) != 5 {
		t.Fatalf("phases: %+v", phases)
	}
	for i, name := range capsule.Phases {
		ms, _ := want.Phase(name)
		if phases[i].Name != name || phases[i].WallMS == nil || *phases[i].WallMS != ms {
			t.Fatalf("phase %s: %+v", name, phases[i])
		}
	}
	if events[0].Event != "start" || events[len(events)-1].Event != "end" {
		t.Fatalf("transcript is not bracketed: %s … %s", events[0].Event, events[len(events)-1].Event)
	}
	// Every record carries seq, checkpoint, event, and the step that
	// produced it (PRODUCT.md §2.7): start and end are the lane's, and a
	// verdict is the step whose word it is.
	for i, e := range events {
		if e.Seq != i+1 || e.Checkpoint != res.Checkpoint || e.Event == "" || e.Step == "" {
			t.Fatalf("event %d: seq %d checkpoint %q event %q step %q", i, e.Seq, e.Checkpoint, e.Event, e.Step)
		}
	}
	if events[0].Step != "lane" || events[len(events)-1].Step != "lane" {
		t.Fatalf("start %q end %q", events[0].Step, events[len(events)-1].Step)
	}
	if v := find("verdict", "verifier"); len(v) != len(res.Verdicts) || len(v) == 0 {
		t.Fatalf("verdicts from verdicts.json: %+v", v)
	}
	// Every record kind renders as one transcript line.
	for _, e := range events {
		if e.Event == "exec" || e.Event == "output" {
			continue // a command's own argv and output, as they were
		}
		if e.Text() == "" || strings.Contains(e.Text(), "\n") {
			t.Fatalf("%s renders as %q", e.Event, e.Text())
		}
	}
	if s := tools[0].SearchText(); !strings.Contains(s, "grep") || !strings.Contains(s, "2:echo helo") {
		t.Fatalf("tool search text: %q", s)
	}
	if phases[0].SearchText() != "" {
		t.Fatal("bookkeeping is searchable")
	}
}

func TestM3_2_WithinBudgetIsNotAnAnomalyAndUnqueuedWorkWaitsZero(t *testing.T) {
	dir, base := fixture(t)
	c := cell(dir, base, "good-agent", goodHarness)
	res, err := Execute(context.Background(), Local{}, Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base,
		Lane: c.Lane, Harness: c.Harness, Verifier: c.Fixture.Verifier,
		Now: scripted(0, 100*time.Millisecond, time.Second, 200*time.Millisecond, 50*time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	tm := res.Metrics.Timing
	// Default budget: 5m plus 6s for each of the two changed lines.
	if tm.QueuedMS != 0 || tm.TotalMS != 1350 || tm.BudgetMS != 300000+2*6000 || tm.Anomaly || tm.Dominant != "execute" {
		t.Fatalf("%+v", tm)
	}
}

func TestM3_2_VerifierRecordsFollowTheHarnessRecordsAndAVerifyOnlyLaneHasNoPrompt(t *testing.T) {
	dir, base := fixture(t)
	c := cell(dir, base, "tracing-agent", tracingHarness)
	reporting := Command{Timeout: 20 * time.Second, Argv: []string{"sh", "-c",
		`printf '%s\n' '{"kind":"tool","name":"sh","input":"sh greet.sh","output":"hello"}' >> "$CHIMERA_TRACE_FILE"; sh verify/check.sh`}}
	res, err := Execute(context.Background(), Local{}, Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base,
		Lane: c.Lane, Brief: c.Fixture.Brief, Harness: c.Harness, Verifier: reporting})
	if err != nil {
		t.Fatal(err)
	}
	var harness, verifierSeq []int
	for _, e := range res.Transcript {
		if e.Event == "tool" && e.Step == "harness" {
			harness = append(harness, e.Seq)
		}
		if e.Event == "tool" && e.Step == "verifier" {
			verifierSeq = append(verifierSeq, e.Seq)
		}
	}
	// The harness's two tool calls are not repeated under the verifier.
	if len(harness) != 2 || len(verifierSeq) != 1 || verifierSeq[0] < harness[1] {
		t.Fatalf("harness %v verifier %v", harness, verifierSeq)
	}

	only, err := Execute(context.Background(), Local{}, Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base,
		Lane: c.Lane, Brief: c.Fixture.Brief, Verifier: c.Fixture.Verifier, VerifyOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range only.Transcript {
		if e.Event == "prompt" {
			t.Fatalf("a verify-only lane recorded a prompt: %+v", e)
		}
	}
	if only.Metrics.Timing == nil || *only.Metrics.Scope != (capsule.Scope{}) {
		t.Fatalf("verify-only metrics: %+v", only.Metrics)
	}
}

func TestM3_2_TraceRecordsAreBoundedAndWhatIsCutIsSaid(t *testing.T) {
	r := &recorder{checkpoint: "ckpt"}
	var b strings.Builder
	for i := 0; i < maxTraceRecords+5; i++ {
		b.WriteString(`{"kind":"note","text":"n"}` + "\n")
	}
	r.ingest("harness", []byte(b.String()), nil)
	if len(r.events) != maxTraceRecords+1 || !strings.Contains(r.events[len(r.events)-1].Body, "5 records of trace.jsonl from the harness exceed the 2000-record bound") {
		t.Fatalf("%d events, last %+v", len(r.events), r.events[len(r.events)-1])
	}
	// One oversized field is cut at the bound and says how much is missing.
	r = &recorder{checkpoint: "ckpt"}
	big, _ := json.Marshal(map[string]string{"kind": "tool", "name": "cat", "output": strings.Repeat("x", maxTraceField+100)})
	r.ingest("harness", big, nil)
	if out := r.events[0].Output; len(out) > maxTraceField+40 || !strings.HasSuffix(out, "…[100 more bytes]") {
		t.Fatalf("output is %d bytes ending %q", len(out), out[len(out)-24:])
	}
	// Empty and absent files add nothing.
	r = &recorder{checkpoint: "ckpt"}
	r.ingest("harness", nil, nil)
	r.ingest("harness", []byte("\n\n"), nil)
	if len(r.events) != 0 {
		t.Fatalf("%+v", r.events)
	}
	// JSON that is not a record — no kind — is malformed, not an empty note.
	r = &recorder{checkpoint: "ckpt"}
	r.ingest("harness", []byte("{}\nnull\n[1]\n{\"kind\":\"note\",\"text\":\"real\"}\n"), nil)
	if len(r.events) != 2 || r.events[0].Body != "real" || !strings.Contains(r.events[1].Body, "3 lines of trace.jsonl from the harness are not JSON records") {
		t.Fatalf("%+v", r.events)
	}
}

// The verifier's records are whatever the trace file holds beyond what the
// harness left. No record is lost to how either of them wrote the file.
func TestM3_2_VerifierRecordsAreNeverLostToHowTheFileWasWritten(t *testing.T) {
	kinds := func(r *recorder) string {
		var out []string
		for _, e := range r.events {
			out = append(out, e.Step+":"+e.Event+":"+e.Body)
		}
		return strings.Join(out, " | ")
	}
	note := func(text string) string { return `{"kind":"note","text":"` + text + `"}` }
	for name, c := range map[string]struct{ harness, after, want string }{
		"appended":                      {note("h1") + "\n", note("h1") + "\n" + note("v1") + "\n", "harness:note:h1 | verifier:note:v1"},
		"appended, no trailing newline": {note("h1"), note("h1") + note("v1") + "\n" + note("v2"), "harness:note:h1 | verifier:note:v1 | verifier:note:v2"},
		"appended after a newline":      {note("h1"), note("h1") + "\n" + note("v1"), "harness:note:h1 | verifier:note:v1"},
		"untouched":                     {note("h1") + "\n", note("h1") + "\n", "harness:note:h1"},
		"rewritten with fewer lines": {note("h1") + "\n" + note("h2") + "\n", note("v1") + "\n",
			"harness:note:h1 | harness:note:h2 | lane:note:trace.jsonl was rewritten by the verifier; every record in it is attributed to the verifier | verifier:note:v1"},
		"rewritten with more lines": {note("h1") + "\n", note("v1") + "\n" + note("v2") + "\n",
			"harness:note:h1 | lane:note:trace.jsonl was rewritten by the verifier; every record in it is attributed to the verifier | verifier:note:v1 | verifier:note:v2"},
		"no harness": {"", note("v1") + "\r\n" + note("v2") + "\r\n", "verifier:note:v1 | verifier:note:v2"},
	} {
		r := &recorder{checkpoint: "ckpt"}
		var seen []byte
		if c.harness != "" {
			r.ingest("harness", []byte(c.harness), nil)
			seen = []byte(c.harness)
		}
		r.ingest("verifier", []byte(c.after), seen)
		if got := kinds(r); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

// The secret gate stands between a trace and the store: a secret a harness
// reports in its trace file blocks the whole Capsule, exactly as one in its
// output does. Nothing is stored, so nothing can be searched.
func TestM3_2_SecretInTraceFileBlocksTheCapsuleBeforeStorage(t *testing.T) {
	dir, base := fixture(t)
	deps, store := testDeps(t)
	leak := Command{Timeout: 20 * time.Second, Argv: []string{"sh", "-c",
		`printf '{"kind":"tool","name":"env","output":"TOKEN=ghp_%s"}\n' "$(printf %036d 7 | tr 0 a)" >> "$CHIMERA_TRACE_FILE"`}}
	rep := mustRun(t, Plan{ID: "leak", K: 1, Cells: []Cell{cell(dir, base, "leaky", leak)}}, deps)
	l := rep.Cells[0].Lanes[0]
	if l.Capsule != "" || l.Pass || !strings.Contains(l.Error, "secret gate") || strings.Contains(l.Error, "ghp_") {
		t.Fatalf("%+v", l)
	}
	if addrs, _ := capsule.List(context.Background(), store); len(addrs) != 0 {
		t.Fatalf("capsule stored despite the gate: %v", addrs)
	}
}

func TestM3_2_LaterLanesOfABenchAreChargedTheirWait(t *testing.T) {
	dir, base := fixture(t)
	deps, _ := testDeps(t)
	// One reading when the bench is accepted, then five per lane.
	deps.Now = scripted(0,
		0, 0, 2*time.Second, 0, 0,
		0, 0, 2*time.Second, 0, 0)
	rep := mustRun(t, Plan{ID: "queue", K: 2, Cells: []Cell{cell(dir, base, "good-agent", goodHarness)}}, deps)
	first, second := rep.Cells[0].Lanes[0].Timing, rep.Cells[0].Lanes[1].Timing
	if first == nil || second == nil || first.QueuedMS != 0 || second.QueuedMS != 2000 || second.TotalMS != 4000 || second.ExecuteMS != 2000 {
		t.Fatalf("first %+v second %+v", first, second)
	}
}

// The secret gate is enforced before a Bench keeps what a lane said: a lane
// whose Capsule the gate refuses keeps no transcript, diff, or verdict words,
// and the HTML report renders none of it — only that the lane has no proof
// and why. A clean lane in the same Bench renders as before.
func TestM3_2_GateRefusedTraceNeverReachesTheBenchReport(t *testing.T) {
	dir, base := fixture(t)
	deps, _ := testDeps(t)
	leak := Command{Timeout: 20 * time.Second, Argv: []string{"sh", "-c",
		`t="ghp_$(printf %036d 7 | tr 0 a)"; echo "canary-output $t"; printf '{"kind":"tool","name":"env","output":{"TOKEN":"%s"}}\n' "$t" >> "$CHIMERA_TRACE_FILE"`}}
	clean := Command{Timeout: 20 * time.Second, Argv: []string{"sh", "-c", `echo clean-lane-output`}}
	rep := mustRun(t, Plan{ID: "leak", K: 1, Cells: []Cell{cell(dir, base, "leaky", leak), cell(dir, base, "clean", clean)}}, deps)
	l := rep.Cells[0].Lanes[0]
	if l.Capsule != "" || !strings.Contains(l.Error, "secret gate") {
		t.Fatalf("%+v", l)
	}
	if len(l.Transcript) != 0 || len(l.Diff) != 0 || len(l.Verdicts) != 0 {
		t.Fatalf("a refused lane kept what it said: %d records, %d diff bytes, %d verdicts", len(l.Transcript), len(l.Diff), len(l.Verdicts))
	}
	if ok := rep.Cells[1].Lanes[0]; ok.Capsule == "" || len(ok.Transcript) == 0 {
		t.Fatalf("clean lane: %+v", ok)
	}
	page, err := RenderPage(rep)
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	for _, banned := range []string{"ghp_", "canary-output"} {
		if strings.Contains(html, banned) {
			t.Fatalf("the report renders %q from a refused lane", banned)
		}
	}
	if !strings.Contains(html, "secret gate") || !strings.Contains(html, "clean-lane-output") {
		t.Fatal("the report does not say why the lane has no proof, or lost the clean lane")
	}
	// Rendering is itself defensive: a report built by hand with a refused
	// lane's transcript still renders none of it.
	l.Transcript = []Event{{Seq: 1, Event: "output", Step: "harness", Line: "canary-output"}}
	l.Verdicts = []capsule.Verdict{{ID: "harness", Criterion: "canary-output", Evidence: "canary-output"}}
	rep.Cells[0].Lanes[0] = l
	page, _ = RenderPage(rep)
	if strings.Contains(string(page), "canary-output") {
		t.Fatal("RenderPage renders a transcript with no Capsule behind it")
	}
}

// probe wraps a Runner and notes, on the real clock, when the harness exited,
// when the lane began fetching its trace (made slow, like a remote sandbox's
// transfer), and when teardown began.
type probe struct {
	Runner
	harness                   string // argv[0] of the harness
	exited, fetched, tornDown time.Time
}

type probeWS struct {
	Workspace
	p *probe
}

func (p *probe) Provision(ctx context.Context, repoDir, baseSHA string) (Workspace, error) {
	ws, err := p.Runner.Provision(ctx, repoDir, baseSHA)
	if err != nil {
		return nil, err
	}
	return &probeWS{ws, p}, nil
}

func (w *probeWS) Exec(ctx context.Context, argv, env []string, timeout time.Duration) ExecResult {
	res := w.Workspace.Exec(ctx, argv, env, timeout)
	if len(argv) > 0 && argv[0] == w.p.harness && w.p.exited.IsZero() {
		w.p.exited = time.Now()
	}
	return res
}

func (w *probeWS) Read(ctx context.Context, name string) ([]byte, error) {
	if name == TraceFile && w.p.fetched.IsZero() {
		w.p.fetched = time.Now()
	}
	return w.Workspace.Read(ctx, name)
}

func (w *probeWS) Teardown(ctx context.Context) error {
	w.p.tornDown = time.Now()
	return w.Workspace.Teardown(ctx)
}

// The phase boundaries are where §2.7 puts them, on a trace large enough
// for a misplaced boundary to show: execute_ms stops the moment the harness
// exits, before its trace is fetched or parsed; collect_ms runs until the
// transcript is serialized, every member written and hashed, and the Capsule
// sealed, leaving after the clock only the timing records themselves.
func TestM3_2_PhaseBoundariesHoldOnALargeTrace(t *testing.T) {
	dir, base := fixture(t)
	// 2000 records of 16 KiB each: a 32 MiB trace, every record at the bound.
	harness := Command{Timeout: time.Minute, Argv: []string{"awk", `BEGIN {
		s = sprintf("%16380s", ""); gsub(/ /, "x", s)
		for (i = 0; i < 2000; i++) printf "{\"kind\":\"note\",\"text\":\"%04d %s\"}\n", i, s > ENVIRON["CHIMERA_TRACE_FILE"]
	}`}}
	// At the last boundary, what the Capsule directory already holds: the
	// order of the work against the clock, not how long a pause took.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var atEnd map[string][]byte
	var clock []time.Time
	now := func() time.Time {
		at := time.Now()
		if clock = append(clock, at); len(clock) == 5 {
			atEnd = map[string][]byte{}
			dirs, _ := filepath.Glob(filepath.Join(tmp, "chimera-capsule-*"))
			for _, d := range dirs {
				filepath.WalkDir(d, func(path string, e fs.DirEntry, err error) error {
					if err == nil && !e.IsDir() {
						rel, _ := filepath.Rel(d, path)
						atEnd[filepath.ToSlash(rel)], _ = os.ReadFile(path)
					}
					return nil
				})
			}
		}
		return at
	}
	p := &probe{Runner: Local{}, harness: "awk"}
	c := cell(dir, base, "large", harness)
	res, err := Execute(context.Background(), p, Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base,
		Lane: c.Lane, Brief: c.Fixture.Brief, Harness: harness, Verifier: verifier, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(res.Dir)
	if len(clock) != 5 {
		t.Fatalf("the lane read the clock %d times, want 5 boundaries", len(clock))
	}
	started, booted, executed, verified, ended := clock[0], clock[1], clock[2], clock[3], clock[4]
	tm := res.Metrics.Timing
	if tm.ExecuteMS != executed.Sub(booted).Milliseconds() || tm.VerifyMS != verified.Sub(executed).Milliseconds() ||
		tm.BootMS+tm.ExecuteMS+tm.VerifyMS+tm.CollectMS != tm.TotalMS || tm.TotalMS != ended.Sub(started).Milliseconds() {
		t.Fatalf("phases do not follow the boundaries: %+v", *tm)
	}
	// execute: stopped after the harness exited and before its trace was
	// fetched — proven by the order of the instants, not by how many
	// milliseconds a pause took, so a loaded machine cannot fail it.
	if executed.Before(p.exited) || executed.After(p.fetched) {
		t.Fatalf("execute ends at %v; harness exited at %v, trace fetched at %v", executed, p.exited, p.fetched)
	}
	// collect: what is left after the clock stops is the timing alone — not
	// the serialization, compression, and hashing of a 32 MiB transcript.
	// When the clock stops, every member but metrics.json is already written,
	// the transcript holds every record but the timing ones, and there is no
	// manifest yet; teardown follows the clock.
	t.Logf("untimed tail %v, collect_ms %d, execute_ms %d", p.tornDown.Sub(ended), tm.CollectMS, tm.ExecuteMS)
	for _, name := range []string{capsule.MemberTranscript, capsule.MemberDiff, capsule.MemberVerdicts, "proof/harness.log", "proof/verifier.log"} {
		if _, ok := atEnd[name]; !ok {
			t.Fatalf("%s was written after the clock stopped (had %d members)", name, len(atEnd))
		}
	}
	for _, name := range []string{capsule.MemberMetrics, capsule.ManifestName} {
		if _, ok := atEnd[name]; ok {
			t.Fatalf("%s was written before the clock stopped", name)
		}
	}
	early, err := capsule.Unzstd(atEnd[capsule.MemberTranscript])
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(early, []byte("\n")); n < 2000 || bytes.Contains(early, []byte(`"event":"phase"`)) {
		t.Fatalf("the transcript held %d records when the clock stopped", n)
	}
	if p.tornDown.Before(ended) {
		t.Fatalf("teardown at %v began before the clock stopped at %v", p.tornDown, ended)
	}
	// The sealed Capsule is whole: every member hashes to its manifest entry,
	// and the transcript (two zstd frames) holds every record, phases last.
	l, err := capsule.Load(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range l.Manifest.Members {
		data, err := os.ReadFile(filepath.Join(res.Dir, filepath.FromSlash(m.Path)))
		sum := sha256.Sum256(data)
		if err != nil || hex.EncodeToString(sum[:]) != m.SHA256 || int64(len(data)) != m.Size {
			t.Fatalf("member %s does not match its manifest entry", m.Path)
		}
	}
	again, err := capsule.Pack(res.Dir, capsule.Meta{Intent: l.Manifest.Intent, Checkpoint: l.Manifest.Checkpoint, Repo: l.Manifest.Repo,
		BaseSHA: l.Manifest.BaseSHA, Lane: l.Manifest.Lane, StartedAt: started, EndedAt: ended, Tags: l.Manifest.Tags})
	if err != nil || again != res.Address {
		t.Fatalf("Pack over the sealed directory gives %s, the lane sealed %s (%v)", again, res.Address, err)
	}
	raw, _ := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	notes, phases := 0, 0
	for i, line := range lines {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil || e.Seq != i+1 {
			t.Fatalf("line %d: %v seq %d", i+1, err, e.Seq)
		}
		switch {
		case e.Event == "note" && e.Step == "harness":
			notes++
		case e.Event == "phase":
			phases++
		}
	}
	if notes != 2000 || phases != len(capsule.Phases) || !strings.Contains(lines[len(lines)-1], `"event":"end"`) {
		t.Fatalf("%d harness records, %d phase records, last %s", notes, phases, lines[len(lines)-1][:40])
	}
}

// The prompt Chimera hands the harness is recorded word for word: the 16 KiB
// field bound is for what a harness reports, not for Chimera's own record.
func TestM3_2_ThePromptIsRecordedWordForWordWhateverItsLength(t *testing.T) {
	dir, base := fixture(t)
	c := cell(dir, base, "good-agent", goodHarness)
	brief := strings.Repeat("make greet.sh print hello; ", 1500) + "the end"
	if len(brief) <= maxTraceField {
		t.Fatal("the brief is within the field bound; the case proves nothing")
	}
	spec := Spec{Intent: c.Fixture.Intent, Repo: c.Fixture.Repo, RepoDir: dir, BaseSHA: base, Lane: c.Lane, Brief: brief,
		Harness: c.Harness, Verifier: c.Fixture.Verifier}
	res, err := Execute(context.Background(), Local{}, spec)
	if err != nil {
		t.Fatal(err)
	}
	l, err := capsule.Load(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := capsule.Unzstd(l.Members[capsule.MemberTranscript])
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e Event
		if json.Unmarshal([]byte(line), &e) == nil && e.Event == "prompt" && e.Step == "lane" {
			if e.Body != strings.TrimSpace(c.Lane.Prompt+"\n\n"+brief) {
				t.Fatalf("prompt is %d bytes, want %d", len(e.Body), len(strings.TrimSpace(c.Lane.Prompt+"\n\n"+brief)))
			}
			return
		}
	}
	t.Fatal("no prompt record")
}
