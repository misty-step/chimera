package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/ledger"
	"chimera/pkg/secretscan"
)

var (
	flagQuery      = flagSpec{Long: "query", Arg: "text", Help: "words that must all appear in one trace record"}
	flagSlowOver   = flagSpec{Long: "slow-over", Arg: "duration", Help: "only runs slower than this (90s, 2m; a bare number is ms)"}
	flagPhase      = flagSpec{Long: "phase", Arg: "name", Help: "what --slow-over measures: queued, boot, execute, verify, collect (default total)"}
	flagAnomalous  = flagSpec{Long: "anomalous", Help: "only runs that took longer than their scope allows"}
	flagKind       = flagSpec{Long: "kind", Arg: "kind", Help: "only records of this kind: " + strings.Join(ledger.Kinds, ", ")}
	flagTraceLimit = flagSpec{Long: "limit", Arg: "n", Help: "most runs to print (default 10)"}
)

// timingLine renders where a run's wall clock went, for humans.
func timingLine(t capsule.Timing) string {
	s := fmt.Sprintf("%s = queued %s + boot %s + execute %s + verify %s + collect %s; budget %s",
		lane.FormatDuration(t.TotalMS), lane.FormatDuration(t.QueuedMS), lane.FormatDuration(t.BootMS), lane.FormatDuration(t.ExecuteMS),
		lane.FormatDuration(t.VerifyMS), lane.FormatDuration(t.CollectMS), lane.FormatDuration(t.BudgetMS))
	if t.Anomaly {
		s += "; ANOMALY (" + t.Dominant + ")"
	}
	return s
}

// parseSlowOver reads a duration bound: a Go duration, or a bare integer
// number of milliseconds (durations are integer milliseconds in JSON).
func parseSlowOver(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
		return n, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("must be a duration such as 90s or 2m, or a number of milliseconds")
	}
	return d.Milliseconds(), nil
}

type searchResult struct {
	Schema     string            `json:"schema"`
	Query      string            `json:"query"`
	Kind       string            `json:"kind"`
	Repo       string            `json:"repo"`
	Phase      string            `json:"phase"`
	SlowOverMS *int64            `json:"slow_over_ms"` // null when no bound was given
	Anomalous  bool              `json:"anomalous"`
	Total      int               `json:"total"`
	Runs       []ledger.TraceRun `json:"runs"`
}

func runTrailSearch(c *ctx) error {
	q := ledger.TraceQuery{Text: c.flags["query"], Kind: c.flags["kind"], Repo: c.flags["repo"], Phase: c.flags["phase"],
		SlowOver: -1, Anomalous: c.flags["anomalous"] == "true"}
	if len(c.args) == 1 {
		if q.Text != "" {
			return usageErr("--query", "given twice (flag and argument)", "nothing searched")
		}
		q.Text = c.args[0]
	}
	res := searchResult{Schema: "chimera.trail.search/v1", Kind: q.Kind, Repo: q.Repo, Phase: "total", Anomalous: q.Anomalous}
	if q.Phase != "" {
		if _, ok := (capsule.Timing{}).Phase(q.Phase); !ok {
			return usageErr("--phase", "must be queued, boot, execute, verify, collect, or total", "nothing searched")
		}
		res.Phase = q.Phase
	}
	if q.Kind != "" && !ledger.ValidKind(q.Kind) {
		return usageErr("--kind", "must be one of "+strings.Join(ledger.Kinds, ", "), "nothing searched")
	}
	if v := c.flags["slow-over"]; v != "" {
		ms, err := parseSlowOver(v)
		if err != nil {
			return usageErr("--slow-over", err.Error(), "nothing searched")
		}
		q.SlowOver, res.SlowOverMS = ms, &ms
	} else if q.Phase != "" {
		return usageErr("--phase", "needs --slow-over", "nothing searched")
	}
	if v := c.flags["limit"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return usageErr("--limit", "must be a positive integer", "nothing searched")
		}
		q.Limit = n
	}
	l, err := c.openLedger()
	if err != nil {
		return err
	}
	defer l.Close()
	found, err := l.SearchTraces(c, q)
	if err != nil {
		if strings.Contains(err.Error(), "no searchable words") {
			return usageErr("--query", err.Error(), "nothing searched")
		}
		return failed("ledger", err, "run 'chimera ledger rebuild'")
	}
	res.Query, res.Total, res.Runs = q.Text, found.Total, found.Runs
	// The query and the repository are echoed back; a secret-shaped one is not.
	if cfg, err := c.loadConfig(); err == nil {
		if gate, err := c.gate(cfg); err == nil {
			for _, echoed := range []*string{&res.Query, &res.Repo} {
				if findings := gate.Scan("", []byte(*echoed)); len(findings) > 0 {
					*echoed = "[screened: " + strings.Join(secretscan.Rules(findings), ", ") + "]"
				}
			}
		}
	}
	if c.json {
		return c.emitJSON(res)
	}
	if len(res.Runs) == 0 {
		c.info("trail search: no runs match")
		return nil
	}
	rows := [][]string{{"CAPSULE", "STATE", "TOTAL", "QUEUED", "BOOT", "EXECUTE", "VERIFY", "BUDGET", "FLAG", "SCOPE", "STARTED", "LANE"}}
	for _, r := range res.Runs {
		t := r.Timing
		phase := func(ms int64) string {
			if !r.Timed {
				return "—" // sealed before phases were measured
			}
			return lane.FormatDuration(ms)
		}
		flag := "—"
		if t.Anomaly {
			flag = "ANOMALY " + t.Dominant
		}
		rows = append(rows, []string{short(r.Capsule), passWord(r.Pass), lane.FormatDuration(t.TotalMS), phase(t.QueuedMS), phase(t.BootMS),
			phase(t.ExecuteMS), phase(t.VerifyMS), phase(t.BudgetMS), flag, fmt.Sprintf("%df/%dl", r.Scope.Files, r.Scope.Lines), dash(r.StartedAt),
			laneLine(capsule.LaneConfig{Runner: r.Runner, Model: r.Model, Harness: r.Harness})})
	}
	out := grid(rows)
	hits := [][]string{{"CAPSULE", "SEQ", "KIND", "STEP", "RECORD"}}
	for _, r := range res.Runs {
		for _, h := range r.Hits {
			hits = append(hits, []string{short(r.Capsule), strconv.Itoa(h.Seq), h.Kind, dash(h.Step), h.Snippet})
		}
		if more := r.Matches - len(r.Hits); more > 0 {
			hits = append(hits, []string{short(r.Capsule), "…", "", "", fmt.Sprintf("%d more; chimera trail show %s", more, short(r.Capsule))})
		}
	}
	if len(hits) > 1 {
		out += "\n" + grid(hits)
	}
	fmt.Fprint(c.inv.Stdout, out)
	if res.Total > len(res.Runs) {
		c.info("trail search: %d of %d runs shown; raise --limit for more", len(res.Runs), res.Total)
	}
	return nil
}

type showResult struct {
	Schema     string             `json:"schema"`
	Capsule    string             `json:"capsule"`
	Intent     string             `json:"intent"`
	Checkpoint string             `json:"checkpoint"`
	Repo       string             `json:"repo"`
	Lane       capsule.LaneConfig `json:"lane"`
	StartedAt  string             `json:"started_at"`
	EndedAt    string             `json:"ended_at"`
	Tags       []string           `json:"tags"`
	Pass       bool               `json:"pass"`
	Verdicts   []capsule.Verdict  `json:"verdicts"`
	WallMS     int64              `json:"wall_ms"`
	Timing     *capsule.Timing    `json:"timing"` // null for a Capsule sealed before phases were measured
	Scope      *capsule.Scope     `json:"scope"`
	Kind       string             `json:"kind"`     // the --kind filter, "" for all
	Total      int                `json:"total"`    // records in the trace, before the filter
	Screened   int                `json:"screened"` // records the gate withheld
	Records    []lane.Event       `json:"records"`
}

var abbrevAddrRE = regexp.MustCompile(`^(?:sha256:)?([0-9a-f]{6,63})$`)

// traceAddress resolves the argument of 'trail show': a full address, or the
// abbreviation a human table printed, looked up in the Ledger.
func (c *ctx) traceAddress(arg string) (capsule.Address, error) {
	if addr, err := capsule.ParseAddress(arg); err == nil {
		return addr, nil
	}
	m := abbrevAddrRE.FindStringSubmatch(arg)
	if m == nil {
		// The argument is not repeated: whatever it is, it is not an address.
		return "", usageErr("address", "not a capsule address (want sha256:<64 hex> or an abbreviation of at least 6 hex)", "nothing fetched")
	}
	l, err := c.openLedger()
	if err != nil {
		return "", err
	}
	defer l.Close()
	matches, err := l.TracesByPrefix(c, m[1])
	if err != nil {
		return "", failed("ledger", err, "run 'chimera ledger rebuild'")
	}
	switch len(matches) {
	case 0:
		return "", &cliError{code: ExitError, object: m[1], msg: "no indexed trace has this address", next: "run 'chimera ledger index', or pass the full address"}
	case 1:
		return capsule.Address(matches[0]), nil
	}
	return "", usageErr(m[1], fmt.Sprintf("abbreviation matches %d traces", len(matches)), "pass more of the address")
}

// screenEvent withholds a record the current gate matches: the Capsule was
// screened when it was written, but the gate's terms may have grown since.
func screenEvent(gate *secretscan.Scanner, e lane.Event) (lane.Event, bool) {
	// The fields as they read, not as JSON encodes them, and structured
	// JSON fields opened as decoded: an escape must not hide a value from the
	// gate. The same screen the Ledger applies before it indexes a record.
	text := strings.Join(append([]string{e.Line, e.Body, e.Input, e.Output, e.Name, e.Path, e.ID, e.Criterion, e.Step}, e.Argv...), "\n")
	findings := ledger.ScreenEvent(gate, e, text)
	if len(findings) == 0 {
		return e, false
	}
	return lane.Event{Seq: e.Seq, Checkpoint: e.Checkpoint, Event: e.Event, Step: e.Step,
		Body: "[screened: " + strings.Join(secretscan.Rules(findings), ", ") + "]"}, true
}

func runTrailShow(c *ctx) error {
	kind := c.flags["kind"]
	if kind != "" && !ledger.ValidKind(kind) && kind != "phase" {
		return usageErr("--kind", "must be one of "+strings.Join(ledger.Kinds, ", ")+", phase", "nothing fetched")
	}
	addr, err := c.traceAddress(c.args[0])
	if err != nil {
		return err
	}
	cfg, err := c.loadConfig()
	if err != nil {
		return err
	}
	store, err := c.openStore(cfg)
	if err != nil {
		return err
	}
	gate, err := c.gate(cfg)
	if err != nil {
		return err
	}
	l, err := fetchCapsule(c, store, addr)
	if err != nil {
		return err
	}
	raw, ok := l.Members[capsule.MemberTranscript]
	if !ok {
		return &cliError{code: ExitError, object: short(string(addr)), msg: "capsule has no transcript", next: "no trace to show"}
	}
	data, err := capsule.Unzstd(raw)
	if err != nil {
		return &cliError{code: ExitError, object: short(string(addr)), msg: "transcript does not decompress", next: "no trace to show"}
	}
	m := l.Manifest
	res := showResult{Schema: "chimera.trail.show/v1", Capsule: string(addr), Intent: m.Intent, Checkpoint: m.Checkpoint, Repo: m.Repo, Lane: m.Lane,
		StartedAt: m.StartedAt, EndedAt: m.EndedAt, Tags: m.Tags, Kind: kind, Records: []lane.Event{}, Verdicts: []capsule.Verdict{}}
	if vs, err := l.Verdicts(); err == nil && len(vs) > 0 {
		res.Verdicts, res.Pass = vs, true
		for i, v := range vs {
			res.Pass = res.Pass && v.Pass
			// A verdict's words come from the verifier: screened like any record.
			findings := gate.Scan("", []byte(v.ID+"\n"+v.Criterion+"\n"+v.Evidence))
			for _, field := range []string{v.ID, v.Criterion, v.Evidence} {
				findings = append(findings, gate.ScanText("", field)...)
			}
			if len(findings) > 0 {
				mark := "[screened: " + strings.Join(secretscan.Rules(findings), ", ") + "]"
				res.Verdicts[i] = capsule.Verdict{ID: mark, Criterion: mark, Pass: v.Pass, Evidence: mark}
				res.Screened++
			}
		}
	}
	if metrics, ok := l.Metrics(); ok {
		res.WallMS, res.Timing, res.Scope = metrics.WallMS, metrics.Timing, metrics.Scope
	}
	withheld := map[int]bool{} // seq of every record the gate matched
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		var ev lane.Event
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Event == "" {
			continue
		}
		res.Total++
		ev, screened := screenEvent(gate, ev)
		if screened {
			res.Screened++
			withheld[ev.Seq] = true
		}
		if kind == "" || ev.Event == kind {
			res.Records = append(res.Records, ev)
		}
	}
	if c.json {
		return c.emitJSON(res)
	}
	rows := [][]string{
		{"CAPSULE", short(res.Capsule)}, {"INTENT", short(res.Intent)}, {"CHECKPOINT", res.Checkpoint}, {"REPO", dash(res.Repo)},
		{"LANE", laneLine(res.Lane)}, {"STARTED", dash(res.StartedAt)}, {"VERDICT", fmt.Sprintf("%s  %d criteria", passWord(res.Pass), len(res.Verdicts))},
	}
	if res.Timing != nil {
		rows = append(rows, []string{"TIMING", timingLine(*res.Timing)})
	} else {
		rows = append(rows, []string{"WALL", lane.FormatDuration(res.WallMS)})
	}
	if res.Scope != nil {
		rows = append(rows, []string{"SCOPE", fmt.Sprintf("%d files, %d lines", res.Scope.Files, res.Scope.Lines)})
	}
	rows = append(rows, []string{"RECORDS", fmt.Sprintf("%d of %d", len(res.Records), res.Total)})
	recs := [][]string{{"SEQ", "KIND", "STEP", "RECORD"}}
	for _, ev := range res.Records {
		text := ev.Text()
		if withheld[ev.Seq] {
			text = ev.Body // the marker: which rules matched, never what
		}
		recs = append(recs, []string{strconv.Itoa(ev.Seq), ev.Event, dash(ev.Step), oneLine(text, 160)})
	}
	fmt.Fprint(c.inv.Stdout, grid(rows)+"\n"+grid(recs))
	return nil
}
