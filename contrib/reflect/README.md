# Daily reflection loop

`chimera-reflect` runs once a day and turns the previous window of agent evidence into durable **Lessons** and
ranked **Upgrade Proposals**. It reads up to four sources: a session archive, the Chimera Ledger, `friction.jsonl`
complaints, and `harness-ledger.jsonl` experiments. It writes a dated briefing. It queues new actionable proposals
exactly once, and it dispatches them only if you explicitly ask it to. The tool is optional operator tooling
(Node.js 22+, standard library only), and nothing in the `chimera` binary depends on it.

| File | Purpose |
| --- | --- |
| `chimera-reflect.mjs` | The CLI and an exported library (`mineSessionArchive`, `mineChimeraLedger`, `mineFriction`, `mineHarnessLedger`, `synthesizeReflection`, `queueProposals`, `runDailyReflection`). |
| `chimera-reflect.service` | systemd user `oneshot` unit that runs it. |
| `chimera-reflect.timer` | Fires the service daily at 08:30 UTC (±2 min) and catches up on missed runs. |
| `reflect.env.example` | Annotated `~/.config/chimera/reflect.env`. |
| `chimera-reflect.test.mjs` | `node --test` suite. It uses real SQLite FTS5 fixtures and runs `systemd-analyze verify` on both units. |

## What one run does

1. **Window.** The window ends at the close of `--date` (UTC), or at the current time if that comes first. It
   reaches back `--window-hours`. A run for a past date is fully deterministic. The daily timer, which runs for
   "today", covers the trailing 24 hours up to the moment it runs.
2. **Mine** each configured source. A source that is unset, missing, or unreadable becomes a warning and is
   skipped. The run continues.
   - **Session archive** (`--session-db`) is read-only SQL:
     - session counts by status, verdict, model, and repo
     - the failure rate, both overall and per model
     - the failing sessions and the slowest sessions
     - duration percentiles
     - an `entries_fts MATCH` search for each `--fts-queries` term, with hit counts, distinct sessions, and three
       `snippet()` samples

     If the window holds no rows, the same summary is computed over the whole archive and marked
     `all-time-fallback`, so even a first run tells you something.
   - **Chimera Ledger** (`--chimera-ledger`) reports pass and verify rates by lane, model, and harness, plus
     benchmark pass rates from the `lanes` table. A capsule counts as verified only if it passed and was not marked
     `verified: false`.
   - **Friction** (`--friction`) groups complaints into clusters by normalized `area` plus a theme. The theme is
     either a fixed vocabulary word (`timeout`, `flaky`, `leak`, `auth`, …) or the complaint's sorted key words.
     Any cluster seen two or more times (up to the end of the window) is **recurring**.
   - **Harness ledger** (`--harness-ledger`) collects the experiments whose latest record has `status: "active"`.
     Each one is reviewed:
     - `contradicted`: friction in the window matches the experiment's own words.
     - `overdue`: active for at least 7 days.
     - `pending`: neither of the above; run its `next_run_check`.
3. **Synthesize** Lessons and Proposals. Each proposal has:
   - `id`: the first 16 hex characters of `sha256("<category>\n<title>")`. Titles never contain counts or dates, so
     the same problem keeps the same ID from one day to the next.
   - `category`: `harness`, `skill`, `workflow`, or `check`.
   - `severity`: `p1`, `p2`, or `p3`.
   - `evidence_count`, `target`, `next_action`, and evidence references.

   Proposals with the same ID are merged. The list is sorted by severity, then evidence, then ID, and capped at
   `--max-proposals`.

   | Signal | Proposal |
   | --- | --- |
   | Recurring friction cluster (≥ 2) | **p1**, category taken from the area and theme |
   | Harness experiment contradicted / overdue | `harness` **p1** / p2 |
   | FTS term in ≥ 2 sessions (≥ 3 → p1; `leak` is always p1) | `timeout`/`retry`/`fallback` → `harness`; `error`/`fail`/`regression`/`leak` → `check`; `blocked`/`friction` → `workflow` |
   | Session failure rate ≥ 20 % with ≥ 2 failures | `workflow` (p1 at ≥ 50 %) |
   | Model failing ≥ 50 % of ≥ 2 sessions | `harness` (p1 at ≥ 75 %) |
   | Ledger lane, model, or harness below 50 % pass over ≥ 2 runs | `harness` (p1 below 25 %) |
   | Slowest session ≥ 3× the median and ≥ 10 min | `workflow` p3 |

4. **Write** `<out-dir>/<YYYY-MM-DD>/` atomically (directory `0700`, files `0600`). A rerun for the same day
   rewrites byte-identical files.
   - `reflection.json`: the full report (`chimera.reflect/v1`). It contains `date`, `window`, `sources`, `metrics`,
     `fts_hits`, `friction_clusters`, `active_experiments`, `lessons`, `proposals`, `proposals_total`, and
     `proposals_dropped`.
   - `reflection.md`: the human briefing.
   - `proposals.json`: the proposals alone (`chimera.reflect.proposals/v1`).
   - `dispatch.json`: written only if a dispatch ran.
5. **Queue** (`--queue-file`). New `p1` and `p2` proposals are appended to a JSONL queue as
   `{"schema":"chimera.reflect.proposal/v1","id":…,"status":"pending","date":…,…}`.
   - The write happens under an exclusive `flock` on `<queue>.lock`, opens the file with `O_NOFOLLOW`, uses mode
     `0600`, and is `fsync`ed.
   - An ID the queue already holds in any status except `done`, `closed`, or `resolved` is skipped. Re-running the
     same day never duplicates an entry.
   - A closed proposal is queued again only if it comes back on a later date.
   - The run refuses to write to a queue that is a symlink or contains a malformed line.
6. **Dispatch** happens only with `--dispatch` plus `--dispatch-cmd`, and never with `--dry-run`.
   - The command runs once for each proposal *newly queued in this run*, so a rerun never dispatches twice. If no
     queue is configured, it runs once for each actionable proposal.
   - It runs as `/bin/sh -c "$CMD"`. The proposal is never inserted into the command string. It reaches the
     command as `CHIMERA_REFLECT_PROPOSAL_{ID,CATEGORY,SEVERITY,TITLE,TARGET,NEXT_ACTION,DATE}` and as one JSON
     line on stdin.
   - Each call has a time limit (`--dispatch-timeout-sec`) and the number of calls is capped by `--max-proposals`.
   - Dispatch stops at the first failure.

**Fail closed.** The run exits `1` in any of these cases: `--out-dir` is not a usable directory, the artifacts
cannot be written, the queue cannot be updated, or any dispatch exits non-zero or times out. Missing optional
sources never cause a failure. Exit `2` means a usage error, for example a bad flag or `--dispatch` without
`--dispatch-cmd`.

## Flags

Every value flag falls back to an environment variable. An explicit flag wins over the variable, and the variable
wins over the default. Empty variables count as unset. Paths may start with `~/`.

| Flag | Variable | Default |
| --- | --- | --- |
| `--date YYYY-MM-DD` | `CHIMERA_REFLECT_DATE` | today (UTC) |
| `--window-hours N` | `CHIMERA_REFLECT_WINDOW_HOURS` | `24` |
| `--session-db PATH` | `CHIMERA_REFLECT_SESSION_DB` | unset (skipped) |
| `--chimera-ledger PATH` | `CHIMERA_REFLECT_CHIMERA_LEDGER` | unset (skipped) |
| `--profile NAME` | `CHIMERA_REFLECT_PROFILE` | unset; without `--chimera-ledger`, reads `chimera --profile NAME ledger dump` |
| `--config PATH` | `CHIMERA_REFLECT_CONFIG` | unset (passed to `chimera` only when set) |
| `--chimera-bin PATH` | `CHIMERA_REFLECT_CHIMERA_BIN` | `chimera` (from `PATH`) |
| `--friction PATHS` | `CHIMERA_REFLECT_FRICTION` | unset; comma-separated for several files |
| `--harness-ledger PATH` | `CHIMERA_REFLECT_HARNESS_LEDGER` | unset (skipped) |
| `--out-dir DIR` | `CHIMERA_REFLECT_OUT_DIR` | `./reflections` |
| `--queue-file PATH` | `CHIMERA_REFLECT_QUEUE_FILE` | unset (no queue) |
| `--dispatch` | `CHIMERA_REFLECT_DISPATCH` (`1`/`true`) | off |
| `--dispatch-cmd CMD` | `CHIMERA_REFLECT_DISPATCH_CMD` | unset |
| `--dispatch-timeout-sec N` | `CHIMERA_REFLECT_DISPATCH_TIMEOUT_SEC` | `300` |
| `--max-proposals N` | `CHIMERA_REFLECT_MAX_PROPOSALS` | `5` (max 50) |
| `--fts-queries CSV` | `CHIMERA_REFLECT_FTS_QUERIES` | `error,fail,timeout,retry,fallback,blocked,leak,regression,friction` |
| `--sqlite-driver MODE` | `CHIMERA_REFLECT_SQLITE_DRIVER` | `auto` (`node:sqlite`, else the `sqlite3` CLI) |
| `--dry-run` | `CHIMERA_REFLECT_DRY_RUN` | off: with it, the run mines and synthesizes but writes nothing (no artifacts, no queue) and dispatches nothing |
| `--json` | — | print the full result as JSON (deterministic for a past `--date`) |

## Input formats

### Session archive (SQLite + FTS5)

```sql
CREATE TABLE sessions(id, source, domain, repo, title, status, verdict, pr_url, model,
                      started_at, ended_at, duration_ms, entry_count);
CREATE TABLE entries(id, session_id, seq, kind, domain, ts, duration_ms, text);
CREATE VIRTUAL TABLE entries_fts USING fts5(text);   -- rowid = entries.rowid
```

- **Timestamps** may be ISO-8601 text, epoch seconds, or epoch milliseconds.
- **Window membership:** a session belongs to the window by `started_at` (or `ended_at` if `started_at` is null).
  An entry belongs to the window by `ts`.
- **Failing sessions** are those whose status or verdict is one of `fail`, `failed`, `error`, `timeout`,
  `blocked`, `aborted`, `crashed`, `rejected`, and so on.
- **Search terms:** each `--fts-queries` term is bound as a parameter and quoted as one FTS5 phrase with a prefix
  `*`. `"`, `NEAR(`, `OR`, `col:`, `^`, and `*` are matched as plain text, never as syntax.
- **Driver:** the database is always opened read-only, with `node:sqlite` or `sqlite3 -readonly`.

### Chimera Ledger

Any one of these:

- the Ledger SQLite file (`traces` and `lanes` tables)
- `chimera ledger dump` output (`{"table":"traces","row":{…}}` per line)
- trace metadata JSONL, one object per line: `{capsule, lane?, model, harness, pass, verified?, started_at|ts}`

A trace's lane comes from `lane` or from a `lane:<name>` tag.

### `friction.jsonl` and `harness-ledger.jsonl`

```json
{"ts":"2026-01-01T09:00:00Z","area":"ci","complaint":"lint check is flaky"}
{"schema":"harness-ledger/v1","id":"exp-boot-budget","date":"2026-01-01","status":"active","critique_source":"friction ci",
 "hypothesis":"a larger boot budget stops sandbox timeouts","mutation":"boot budget 60s -> 180s","next_run_check":"zero boot timeouts in 3 runs"}
```

In the harness ledger, an `id` may appear more than once; its last record wins (append a status change such as
`{"id":"exp-boot-budget","status":"kept"}`). Malformed lines are counted and skipped. Records dated after the
reflection window are ignored.

## Install

```sh
install -Dm0755 contrib/reflect/chimera-reflect.mjs ~/.local/bin/chimera-reflect
install -Dm0644 -t ~/.config/systemd/user \
  contrib/reflect/chimera-reflect.service contrib/reflect/chimera-reflect.timer
install -Dm0600 contrib/reflect/reflect.env.example ~/.config/chimera/reflect.env   # then edit
```

The service reads the optional `~/.config/chimera/reflect.env` (keep it `0600` and out of every repository).
systemd does not expand `~` or `%h` inside it, but `chimera-reflect` expands a leading `~/` itself. The unit has no
`WorkingDirectory=`, so set `CHIMERA_REFLECT_OUT_DIR`; otherwise reflections land in `~/reflections`. The unit is
queue-only. It dispatches only if `reflect.env` sets both `CHIMERA_REFLECT_DISPATCH=1` and
`CHIMERA_REFLECT_DISPATCH_CMD`.

```sh
chimera-reflect --dry-run                             # mine + synthesize, write nothing
chimera-reflect --date "$(date -u -d yesterday +%F)"  # one real run for yesterday

systemctl --user daemon-reload
systemctl --user start chimera-reflect.service        # one run now
systemctl --user status chimera-reflect.service
systemctl --user enable --now chimera-reflect.timer
systemctl --user list-timers chimera-reflect.timer
```

A failed run leaves the unit `failed`, so it also shows up in `systemctl --user --failed`. To keep the timer running
while you are logged out, run `loginctl enable-linger "$USER"` once.

## Safety and redaction

- Every source is opened read-only. The SQL is fixed, and every value (window bounds, FTS5 expressions) is bound as
  a parameter. The CLI driver quotes values as SQL literals.
- Free text is redacted before it reaches an artifact, stdout, the queue, or a dispatch. This covers snippets,
  titles, complaints, and experiment fields. Redaction masks:
  - API keys and tokens (`sk-…`, `ghp_…`, `github_pat_…`, `xox?-…`, `AKIA…`, JWTs)
  - `Bearer`/`Basic` credentials
  - `key=`, `token=`, and `password=` values
  - private-key blocks
  - email addresses
  - `/home/<user>` paths

  Redaction is a safety net, not a guarantee: treat reflections as sensitive. That is why they are `0600` and never
  belong in Git, in line with the "no evidence in Git" rule in `AGENTS.md`.
- Mined text never reaches a shell. Dispatch receives the proposal only through environment variables and stdin.
- Blast radius is bounded: at most `--max-proposals` proposals are queued or dispatched per run, each dispatch has a
  time limit, and dispatch stops after the first failure.

## Test

```sh
node --test contrib/reflect/chimera-reflect.test.mjs
```

The `sqlite3` CLI parity test is skipped on hosts without `sqlite3`. The unit checks are skipped on hosts without
`systemd-analyze`.
