package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"chimera/pkg/capsule"
	"chimera/pkg/lane"
	"chimera/pkg/secretscan"
)

// Trace is one row of the traces table: one Capsule's run, with where its
// wall clock went (PRODUCT.md §2.7). Like every Ledger row it is derived from
// the Capsule alone and rebuilt from it at any time.
type Trace struct {
	Capsule    string `json:"capsule"`
	Repo       string `json:"repo"`
	Intent     string `json:"intent"`
	Checkpoint string `json:"checkpoint"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at"`
	Model      string `json:"model"`
	Harness    string `json:"harness"`
	Runner     string `json:"runner"`
	Tags       string `json:"tags"` // space-separated, sorted
	Verdicts   int    `json:"verdicts"`
	Pass       bool   `json:"pass"` // every criterion passed, and there is at least one
	// Timed is false for a Capsule sealed without phase timing: its total is
	// its wall time and its phases are zero.
	Timed    bool           `json:"timed"`
	Timing   capsule.Timing `json:"timing"`
	Scope    capsule.Scope  `json:"scope"`
	Records  int            `json:"records"`  // trace records indexed
	Screened int            `json:"screened"` // records whose text the gate withheld from the index
}

// TraceRecord is one searchable record of a trace: one transcript event.
type TraceRecord struct {
	Capsule string `json:"capsule"`
	Seq     int    `json:"seq"`
	Kind    string `json:"kind"` // the event: prompt, tool, decision, artifact, output, exec, verdict, note
	Step    string `json:"step"`
	Text    string `json:"text"`
}

// Kinds are the record kinds a trace search can be narrowed to.
var Kinds = []string{"prompt", "tool", "decision", "artifact", "note", "exec", "output", "verdict"}

// ValidKind reports whether s names a record kind.
func ValidKind(s string) bool {
	for _, k := range Kinds {
		if k == s {
			return true
		}
	}
	return false
}

const traceSchemaSQL = `
CREATE TABLE traces(
  capsule TEXT PRIMARY KEY, repo TEXT NOT NULL, intent TEXT NOT NULL, checkpoint TEXT NOT NULL,
  started_at TEXT NOT NULL, ended_at TEXT NOT NULL, model TEXT NOT NULL, harness TEXT NOT NULL, runner TEXT NOT NULL,
  tags TEXT NOT NULL, verdicts INTEGER NOT NULL, pass INTEGER NOT NULL, timed INTEGER NOT NULL,
  queued_ms INTEGER NOT NULL, boot_ms INTEGER NOT NULL, execute_ms INTEGER NOT NULL, verify_ms INTEGER NOT NULL,
  collect_ms INTEGER NOT NULL, total_ms INTEGER NOT NULL, budget_ms INTEGER NOT NULL, anomaly INTEGER NOT NULL,
  dominant TEXT NOT NULL, files INTEGER NOT NULL, lines INTEGER NOT NULL, records INTEGER NOT NULL, screened INTEGER NOT NULL);
CREATE INDEX traces_total ON traces(total_ms);
CREATE INDEX traces_started ON traces(started_at);
CREATE VIRTUAL TABLE trace_fts USING fts5(text, capsule UNINDEXED, seq UNINDEXED, kind UNINDEXED, step UNINDEXED, tokenize='unicode61');
`

const traceCols = `t.capsule,t.repo,t.intent,t.checkpoint,t.started_at,t.ended_at,t.model,t.harness,t.runner,t.tags,t.verdicts,t.pass,t.timed,
  t.queued_ms,t.boot_ms,t.execute_ms,t.verify_ms,t.collect_ms,t.total_ms,t.budget_ms,t.anomaly,t.dominant,t.files,t.lines,t.records,t.screened`

func scanTrace(row interface{ Scan(...any) error }, extra ...any) (Trace, error) {
	var t Trace
	dst := append([]any{&t.Capsule, &t.Repo, &t.Intent, &t.Checkpoint, &t.StartedAt, &t.EndedAt, &t.Model, &t.Harness, &t.Runner, &t.Tags,
		&t.Verdicts, &t.Pass, &t.Timed, &t.Timing.QueuedMS, &t.Timing.BootMS, &t.Timing.ExecuteMS, &t.Timing.VerifyMS, &t.Timing.CollectMS,
		&t.Timing.TotalMS, &t.Timing.BudgetMS, &t.Timing.Anomaly, &t.Timing.Dominant, &t.Scope.Files, &t.Scope.Lines, &t.Records, &t.Screened}, extra...)
	return t, row.Scan(dst...)
}

// screenedText is what the index holds in place of a record the gate
// matched: the rule IDs, never the value. The Capsule itself is immutable
// and unchanged; this only keeps the derived index from repeating it.
func screenedText(findings []secretscan.Finding) string {
	return "[screened: " + strings.Join(secretscan.Rules(findings), ", ") + "]"
}

// ScreenEvent is what the gate finds in one trace record: every field as it
// reads, not as JSON encodes it, and every field that holds JSON — a tool's
// structured input or output — opened and read as decoded, however deep, so
// no escape hides a value from the gate. text is the record as indexed.
func ScreenEvent(gate *secretscan.Scanner, ev lane.Event, text string) []secretscan.Finding {
	findings := gate.Scan("", []byte(text))
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.Rule] = true
	}
	for _, field := range append([]string{ev.Line, ev.Body, ev.Input, ev.Output, ev.Name, ev.Path, ev.ID, ev.Criterion, ev.Step}, ev.Argv...) {
		if field == "" {
			continue
		}
		for _, f := range gate.ScanText("", field) {
			if !rules[f.Rule] {
				rules[f.Rule] = true
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// DeriveTrace maps one verified Capsule to its trace rows. gate screens every
// record's text before it can enter the index; nil means the built-in rules.
// A Capsule without a transcript has no trace.
func DeriveTrace(l *capsule.Local, gate *secretscan.Scanner) (*Trace, []TraceRecord, error) {
	raw, ok := l.Members[capsule.MemberTranscript]
	if !ok {
		return nil, nil, nil
	}
	data, err := capsule.Unzstd(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("transcript: unreadable")
	}
	if gate == nil {
		gate = secretscan.New(nil)
	}
	m := l.Manifest
	addr := string(l.Address)
	t := &Trace{Capsule: addr, Repo: m.Repo, Intent: m.Intent, Checkpoint: m.Checkpoint, StartedAt: m.StartedAt, EndedAt: m.EndedAt,
		Model: m.Lane.Model, Harness: m.Lane.Harness, Runner: m.Lane.Runner, Tags: strings.Join(m.Tags, " ")}
	verdicts, err := l.Verdicts()
	if err != nil {
		return nil, nil, err
	}
	t.Verdicts, t.Pass = len(verdicts), len(verdicts) > 0
	for _, v := range verdicts {
		if !v.Pass {
			t.Pass = false
		}
	}
	metrics, hasMetrics := l.Metrics()
	switch {
	case hasMetrics && metrics.Timing != nil:
		t.Timed, t.Timing = true, *metrics.Timing
	case hasMetrics:
		t.Timing.TotalMS = metrics.WallMS
	default:
		if a, errA := time.Parse(time.RFC3339, m.StartedAt); errA == nil {
			if b, errB := time.Parse(time.RFC3339, m.EndedAt); errB == nil {
				t.Timing.TotalMS = b.Sub(a).Milliseconds()
			}
		}
	}
	if hasMetrics && metrics.Scope != nil {
		t.Scope = *metrics.Scope
	} else {
		t.Scope = capsule.DiffScope(l.Members[capsule.MemberDiff])
	}

	var records []TraceRecord
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		var ev lane.Event
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Event == "" {
			continue
		}
		// One row per trace record (PRODUCT.md §2.3); bookkeeping (start,
		// end, a phase, an exit) has a row with no text, so no word finds it.
		text := strings.TrimSpace(ev.SearchText())
		seq := ev.Seq
		if seq <= 0 {
			seq = i + 1
		}
		if findings := ScreenEvent(gate, ev, text); len(findings) > 0 {
			text = screenedText(findings)
			t.Screened++
		}
		records = append(records, TraceRecord{Capsule: addr, Seq: seq, Kind: ev.Event, Step: ev.Step, Text: text})
	}
	t.Records = len(records)
	return t, records, nil
}

func insertTrace(ctx context.Context, tx *sql.Tx, t *Trace, records []TraceRecord) error {
	if t == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO traces(capsule,repo,intent,checkpoint,started_at,ended_at,model,harness,runner,tags,verdicts,pass,timed,
		queued_ms,boot_ms,execute_ms,verify_ms,collect_ms,total_ms,budget_ms,anomaly,dominant,files,lines,records,screened)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.Capsule, t.Repo, t.Intent, t.Checkpoint, t.StartedAt, t.EndedAt, t.Model, t.Harness, t.Runner, t.Tags, t.Verdicts, t.Pass, t.Timed,
		t.Timing.QueuedMS, t.Timing.BootMS, t.Timing.ExecuteMS, t.Timing.VerifyMS, t.Timing.CollectMS, t.Timing.TotalMS, t.Timing.BudgetMS,
		t.Timing.Anomaly, t.Timing.Dominant, t.Scope.Files, t.Scope.Lines, t.Records, t.Screened); err != nil {
		return fmt.Errorf("ledger insert failed")
	}
	for _, r := range records {
		if _, err := tx.ExecContext(ctx, `INSERT INTO trace_fts(text, capsule, seq, kind, step) VALUES(?,?,?,?,?)`, r.Text, r.Capsule, r.Seq, r.Kind, r.Step); err != nil {
			return fmt.Errorf("ledger insert failed")
		}
	}
	return nil
}

// TraceQuery describes a trace search. Every condition given must hold.
type TraceQuery struct {
	Text      string // words that must all appear in one record; "" matches every run
	Kind      string // only records of this kind; "" for all
	Repo      string // only runs of this repository; "" for all
	Phase     string // the phase SlowOver measures; "" means total
	SlowOver  int64  // only runs whose Phase took longer than this many ms; negative for no bound
	Anomalous bool   // only runs flagged as taking longer than their scope allows
	Limit     int    // most runs returned; 0 means 10
	Hits      int    // most matching records returned per run; 0 means 3
}

// TraceHit is one matching record of a run.
type TraceHit struct {
	Seq     int    `json:"seq"`
	Kind    string `json:"kind"`
	Step    string `json:"step"`
	Snippet string `json:"snippet"`
}

// TraceRun is one run a search found, with its matching records.
type TraceRun struct {
	Trace
	Matches int        `json:"matches"` // records that matched, of which Hits holds the first few
	Hits    []TraceHit `json:"hits"`
}

// TraceResult is the answer to a trace search.
type TraceResult struct {
	Total int        `json:"total"` // runs that matched before the limit
	Runs  []TraceRun `json:"runs"`
}

func phaseColumn(phase string) (string, error) {
	if phase == "" {
		phase = "total"
	}
	if _, ok := (capsule.Timing{}).Phase(phase); !ok {
		return "", fmt.Errorf("unknown phase %q", phase)
	}
	return "t." + phase + "_ms", nil
}

// SearchTraces finds runs by what their traces say and by where their wall
// clock went. It reads the index only: no Capsule is fetched, and a result
// carries at most Limit runs of at most Hits snippets each, however much
// history there is. Order is slowest first when the search is about time
// (SlowOver or Anomalous), newest first otherwise; ties break by address.
func (l *Ledger) SearchTraces(ctx context.Context, q TraceQuery) (*TraceResult, error) {
	if q.Limit <= 0 {
		q.Limit = 10
	}
	if q.Hits <= 0 {
		q.Hits = 3
	}
	col, err := phaseColumn(q.Phase)
	if err != nil {
		return nil, err
	}
	if q.Kind != "" && !ValidKind(q.Kind) {
		return nil, fmt.Errorf("unknown kind %q", q.Kind)
	}
	var match string
	var words []string
	if strings.TrimSpace(q.Text) != "" {
		if match, words = ftsQuery(q.Text); match == "" {
			return nil, fmt.Errorf("query has no searchable words")
		}
	}

	// recordWhere selects records; runWhere selects runs.
	var recordWhere, runWhere []string
	var recordArgs, runArgs []any
	if match != "" {
		recordWhere, recordArgs = append(recordWhere, "trace_fts MATCH ?"), append(recordArgs, match)
	}
	if q.Kind != "" {
		recordWhere, recordArgs = append(recordWhere, "trace_fts.kind = ?"), append(recordArgs, q.Kind)
	}
	if len(recordWhere) > 0 {
		recordWhere = append(recordWhere, "trace_fts.text != ''") // a bookkeeping row is never a match
	}
	if q.Repo != "" {
		runWhere, runArgs = append(runWhere, "t.repo = ?"), append(runArgs, q.Repo)
	}
	if q.SlowOver >= 0 {
		runWhere, runArgs = append(runWhere, col+" > ?"), append(runArgs, q.SlowOver)
		if col != "t.total_ms" {
			runWhere = append(runWhere, "t.timed = 1") // a phase is known only where it was measured
		}
	}
	if q.Anomalous {
		runWhere = append(runWhere, "t.anomaly = 1")
	}
	order := "t.started_at DESC, t.capsule"
	if q.SlowOver >= 0 || q.Anomalous {
		order = col + " DESC, t.capsule"
	}
	and := func(conds []string) string {
		if len(conds) == 0 {
			return "1=1"
		}
		return strings.Join(conds, " AND ")
	}

	var sqlText string
	var args []any
	byRecord := len(recordWhere) > 0
	if byRecord {
		sqlText = `SELECT ` + traceCols + `, count(*) FROM trace_fts JOIN traces t ON t.capsule = trace_fts.capsule
			WHERE ` + and(recordWhere) + ` AND ` + and(runWhere) + ` GROUP BY t.capsule ORDER BY ` + order
		args = append(append(args, recordArgs...), runArgs...)
	} else {
		sqlText = `SELECT ` + traceCols + `, 0 FROM traces t WHERE ` + and(runWhere) + ` ORDER BY ` + order
		args = runArgs
	}
	rows, err := l.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, fmt.Errorf("ledger query failed")
	}
	res := &TraceResult{Runs: []TraceRun{}}
	for rows.Next() {
		res.Total++
		if len(res.Runs) >= q.Limit {
			continue // counted, not carried
		}
		var matches int
		t, err := scanTrace(rows, &matches)
		if err != nil {
			rows.Close()
			return nil, err
		}
		res.Runs = append(res.Runs, TraceRun{Trace: t, Matches: matches, Hits: []TraceHit{}})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if !byRecord {
		return res, nil
	}
	for i := range res.Runs {
		run := &res.Runs[i]
		hits, err := l.db.QueryContext(ctx, `SELECT seq, kind, step, text FROM trace_fts WHERE `+and(recordWhere)+` AND trace_fts.capsule = ?
			ORDER BY CAST(seq AS INTEGER) LIMIT ?`, append(append([]any{}, recordArgs...), run.Capsule, q.Hits)...)
		if err != nil {
			return nil, fmt.Errorf("ledger query failed")
		}
		for hits.Next() {
			var h TraceHit
			var text string
			if err := hits.Scan(&h.Seq, &h.Kind, &h.Step, &text); err != nil {
				hits.Close()
				return nil, err
			}
			h.Snippet = traceSnippet(text, words)
			run.Hits = append(run.Hits, h)
		}
		if err := hits.Err(); err != nil {
			hits.Close()
			return nil, err
		}
		hits.Close()
	}
	return res, nil
}

// Traces returns every trace row, sorted by capsule.
func (l *Ledger) Traces(ctx context.Context) ([]Trace, error) {
	rows, err := l.db.QueryContext(ctx, "SELECT "+traceCols+" FROM traces t ORDER BY t.capsule")
	if err != nil {
		return nil, fmt.Errorf("ledger unreadable")
	}
	defer rows.Close()
	var out []Trace
	for rows.Next() {
		t, err := scanTrace(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// traceRecords returns every indexed record, sorted by capsule, then seq.
func (l *Ledger) traceRecords(ctx context.Context) ([]TraceRecord, error) {
	rows, err := l.db.QueryContext(ctx, "SELECT capsule, seq, kind, step, text FROM trace_fts")
	if err != nil {
		return nil, fmt.Errorf("ledger unreadable")
	}
	defer rows.Close()
	var out []TraceRecord
	for rows.Next() {
		var r TraceRecord
		if err := rows.Scan(&r.Capsule, &r.Seq, &r.Kind, &r.Step, &r.Text); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Capsule != out[j].Capsule {
			return out[i].Capsule < out[j].Capsule
		}
		return out[i].Seq < out[j].Seq
	})
	return out, rows.Err()
}

// TracesByPrefix returns the addresses of indexed traces whose hex digest
// starts with prefix, sorted; at most ten.
func (l *Ledger) TracesByPrefix(ctx context.Context, prefix string) ([]string, error) {
	rows, err := l.db.QueryContext(ctx, "SELECT capsule FROM traces WHERE substr(capsule, 8, ?) = ? ORDER BY capsule LIMIT 10", len(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("ledger unreadable")
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// maxTraceSnippet bounds one hit, in runes.
const maxTraceSnippet = 120

// traceSnippet picks the line of a record that holds the most query words
// (the first such line; the first non-empty line when there are no words),
// collapsed, and cut to a window around the first word it holds.
func traceSnippet(text string, words []string) string {
	best, bestCount := "", -1
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		low, count := strings.ToLower(line), 0
		for _, w := range words {
			if strings.Contains(low, strings.ToLower(w)) {
				count++
			}
		}
		if count > bestCount {
			best, bestCount = line, count
		}
	}
	r := []rune(oneLine(Printable(best)))
	if len(r) <= maxTraceSnippet {
		return string(r)
	}
	start := 0
	low := strings.ToLower(string(r))
	for _, w := range words {
		if i := strings.Index(low, strings.ToLower(w)); i >= 0 {
			if at := len([]rune(low[:i])) - maxTraceSnippet/3; at > start {
				start = at
			}
			break
		}
	}
	if start+maxTraceSnippet > len(r) {
		start = len(r) - maxTraceSnippet
	}
	out := string(r[start : start+maxTraceSnippet-1])
	if start > 0 {
		out = "…" + string(r[start+1:start+maxTraceSnippet-1])
	}
	return out + "…"
}

// screenEntries withholds, line by line, what the gate matches in the rows a
// Capsule yields (verdict criteria and evidence, claims): the same screen as
// for trace records, so no row derived from a Capsule can repeat a value the
// gate of the day knows.
func screenEntries(gate *secretscan.Scanner, entries []Entry) {
	if gate == nil {
		gate = secretscan.New(nil)
	}
	for i := range entries {
		lines := strings.Split(entries[i].Body, "\n")
		hit := false
		for j, line := range lines {
			// A line that is JSON (verdict evidence quoting structured
			// output) is read as decoded, like a trace record.
			if findings := gate.ScanText("", line); len(findings) > 0 {
				hit = true
				lines[j] = screenedText(findings)
			}
		}
		if hit {
			entries[i].Body = strings.Join(lines, "\n")
		}
	}
}
