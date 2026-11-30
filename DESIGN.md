# Chimera — DESIGN

> Active Folio, part 2 of 2. How Chimera looks and behaves at its surfaces: the command line, the HTTP API that
> mirrors it, and the static HTML reports (Trail, Bench). `PRODUCT.md` says what; this file says how it feels.
> The reference rendering lives in `folio/assets/trail-reference/`.

---

## 1. Command line

Chimera is a Unix tool first. Scripts and agents are its main users; humans are a close second. Every rule below
exists so that output can be piped, diffed, and trusted.

### 1.1 Grammar

```text
chimera <noun> <verb> [args] [--flags]      # chimera capsule push ./out
chimera <verb> [args]                       # top-level verbs only: run, lane, bench, why, preflight, trail, version, serve
```

- Nouns: `capsule`, `ledger`, `lane`, `land`, `lint`, `ring0`, `inlet`, `trail`. Verbs are imperative and short.
- `trail` is both. `chimera trail <base>..<head>` reviews a range; `chimera trail search` and `chimera trail
  show` read the traces behind it. A range always contains `..`, so the two cannot be confused.
- Flags are long-form GNU style (`--intent`, `--json`); the only short flags are `-K`, `-h`, `-q`.
- Positional arguments are things (paths, refs, addresses); flags are modifiers. A command never takes more than
  two positionals.
- `--help` is generated from the same table that defines the command and fits in 24 lines.

- `chimera run` and `chimera lane` accept one of `--lane <name>`, `--lane-file <path>` (JSON/YAML),
  or `--lane-json <json>`. HTTP `POST /v1/run` accepts the same names in `flags`; `lane-file` is
  relative to the server's working directory, not the caller's. Only trusted operators should have run access.
- External verifier runs always print one `chimera.lane.handoff/v1` JSON object on stdout, even without
  `--json`. Its status is `pending_external_verifier` (exit 3 / HTTP 202). Write the bound report
  to `verdicts.json` and run the supplied `settle_command` in the same runtime (config, profile and
  working directory). `lane settle --json` and `POST /v1/lane/settle` return `chimera.lane.settle/v1`
  with the new `capsule`, `parent`, `base_sha`, `head_tree`, `pass` and `verdicts`, even when a
  criterion fails (exit 1 / HTTP 422). Other failures use `chimera.error/v1`. Without `--json`, a
  recorded settlement prints the new address. The HTTP `flags.verdicts` value is a server-side path.
- `chimera bench --matrix <file>` uses `axes` mapping LaneConfig field names or dotted paths
  (such as `sandbox.environment`) to lists of alternatives. A list-valued field takes one list
  per alternative, for example `skills: [[review], [review, test]]`. `system_prompt`, `reasoning`,
  `model`, `harness`, `mcps`, and `tools` use the same product. Each Capsule records the full cell config.

### 1.2 Streams and formats

- **stdout is data. stderr is everything else.** Progress, warnings, and hints never touch stdout.
- **`--json` on every command**, reads and writes alike; `serve`, which answers over HTTP instead, is the one
  exception. JSON output is one object (or JSONL for streams, such as `ledger dump`), with a `schema` field such
  as `"chimera.why/v1"`. Fields are only added within a schema version, never renamed or removed. A command
  that writes one thing prints the bare value without the flag (an address, a commit) and an object with it.
- **`--help --json`** emits the command table as `chimera.help/v1`: for every command its path, usage, summary,
  arguments, flags, whether it `reads` (writes nothing, whatever its flags), and its HTTP route. It is the table
  that parses arguments and prints `--help`; an agent reads the grammar instead of scraping it.
- Human output is aligned plain text. Tables use two-space gutters, no box-drawing, header row in caps.
- Ordering is deterministic: by key, then by path, then by time. Same inputs, same bytes.
- Times are RFC 3339 UTC (`2026-11-26T19:04:11Z`). Durations are integer milliseconds in JSON, `1.42s` / `3m07s`
  for humans. Hashes print in full in JSON and abbreviated to 12 hex characters for humans.

### 1.3 Exit codes

| Code | Meaning                                                                                           |
|------|---------------------------------------------------------------------------------------------------|
| `0`  | OK. The request completed and the answer is final.                                                |
| `1`  | Error. Something failed or a gate refused (leak found, hash mismatch, verifier failed, stale CAS).|
| `2`  | Usage. Bad flags, missing arguments, invalid config. Nothing was attempted.                       |
| `3`  | Pending. The request is valid but the answer is not final (lane running, change queued, upload unconfirmed). Retry later. |

No other codes. Signals exit `1` after cleanup.

### 1.4 Terminal behavior

- ANSI color and cursor control only when stdout (for data) or stderr (for progress) is a TTY **and** `NO_COLOR`
  is unset **and** `TERM` is not `dumb`. Off a TTY the output contains zero escape bytes.
- Color carries no meaning on its own. Status is always also a word: `PASS`, `FAIL`, `PENDING`, `STALE`.
- Progress is a single rewritten stderr line on TTYs, nothing otherwise. `-q` suppresses everything but data
  and errors.

### 1.5 Errors

```text
chimera: capsule push: member transcript.jsonl.zst: secret gate: 2 findings (rule cloud-key, jwt); nothing uploaded
```

- One line, lowercase, `chimera: <command>: <object>: <what failed>; <consequence or next action>`.
- With `--json`, errors are `{"schema":"chimera.error/v1","code":1,"command":"…","message":"…","findings":[…]}`
  on stdout and the human line on stderr.
- **Zero secret values in stdout or stderr, ever.** Findings name the file, line, column, and rule. Credentials
  in config or env are never echoed, even in `--debug`; they print as `<set>` or `<unset>`.

### 1.6 HTTP

`chimera serve` is the command line behind a port. It adds no behavior and no vocabulary.

```text
POST /v1/<noun>/<verb>      {"args":["…"],"flags":{"query":"timeout","anomalous":true,"limit":5}}
POST /v1/<verb>             the same, for top-level verbs
GET  /v1/<noun>/<verb>?query=timeout&anomalous=true&arg=…     only for commands that write nothing
GET  /v1                    the command table, chimera.help/v1
GET  /healthz               status and the running release, chimera.health/v1
POST /v1/inlet/nit          the Inlet (PRODUCT.md §2.6), when the inlet block is configured
```

- **The body is the command line.** `args` are the positionals; `flags` maps a flag's long name to a boolean
  (a switch), a string or number (a value), or an array (a repeatable flag). `-K` is `"k"`. `--json` is always
  on. `--config` and `--help` are not a caller's to set: the config is the server's, the help is `GET /v1`.
  Positionals are passed after `--`, so none can be read as a flag. Select a runtime with top-level
  `"profile":"acme-a"` on POST or `?profile=acme-a` on GET command routes. The separately authenticated Inlet
  and the `serve` process itself are not profile-selectable.
- **The answer is the command's `--json`**, byte for byte. Errors are `chimera.error/v1`.
- **Every route is in `GET /v1`.** Each row's `http` is its route and methods; `inlet nit` carries the Inlet's,
  `POST /v1/inlet/nit`, with `"body":"chimera.nit/v1"` because that endpoint takes the element's payload, not
  the command line. Only `serve` has `"http":null`.
- **The exit code is the status**, and the `X-Chimera-Exit` header:

  | Exit | Status | Meaning                                          |
  |------|--------|--------------------------------------------------|
  | `0`  | `200`  | OK; the answer is final.                         |
  | `1`  | `422`  | It failed, or a gate refused.                    |
  | `2`  | `400`  | Usage; nothing was attempted.                    |
  | `3`  | `202`  | Pending; ask again later.                        |

  The server's own refusals: `401` no or wrong token, `403` wrong host or origin, `404` no such command, `405`
  wrong method (a `GET` on a command that writes), `500` a server error.
- **Requests are synchronous.** The connection is the job: hanging up cancels the command, as an interrupt
  does at a terminal; interrupting the server cancels every command it is running and waits for their
  cleanup. One writing command runs at a time; reads run alongside. A lane's wait for its turn is its
  `queued_ms`.
- **Closed by default.** Without `CHIMERA_SERVE_TOKEN` the server listens on loopback only, refuses to start
  on any other address, and refuses a request whose `Host` is not loopback. With it, every `/v1` request needs
  `Authorization: Bearer <token>`. A request carrying another origin's `Origin` is refused either way, and a
  `POST` must be `application/json`: one that declares any other type, or sends a body and declares none, is
  refused (a `POST` with neither a type nor a body is the command with no arguments). `/healthz` needs no token. The Inlet endpoint is guarded by the Inlet's own
  rules, not the token: its callers hold an edge session.
- **stderr is the access log**: one JSON object per request with time, method, path, status, exit code, and
  milliseconds. Never a query string, a body, or a header.

---

## 2. Static reports: Trail and Bench pages

The Trail page is where an owner decides whether to trust a change. It must read like a well-set technical
monograph: dense, calm, exact. Nothing on it is decoration; nothing on it talks to the reader.

### 2.1 Principles

- **Failures first.** Order of sections: Open risk → Unmet intent → Missing proof → Verdicts → Media → Commits.
  Empty sections collapse to a single hairline row reading `None.`
- **No single score.** Every verdict is visible. Summary counts are counts, not grades.
- **No narrator copy.** No "Great news!", no "Here's what happened", no emoji. Labels are nouns; values are data.
- **One click to the transcript.** Every verdict, risk item, and commit links to the transcript lines that
  produced it.

### 2.2 Tokens

| Token          | Light       | Dark        | Use                                                      |
|----------------|-------------|-------------|----------------------------------------------------------|
| `--paper`      | `#F6F5F2`   | `#101114`   | Page background. The only surface color.                 |
| `--ink`        | `#16171A`   | `#ECEAE4`   | Body text, values. 16.4:1 / 15.7:1.                      |
| `--muted`      | `#5B5E66`   | `#9A9DA4`   | Labels, metadata, captions. 6.0:1 / 7.0:1.               |
| `--rule`       | `#D8D5CE`   | `#2A2C31`   | 1px hairlines and table rules.                           |
| `--accent`     | `#1F45C8`   | `#7C9BFF`   | Cobalt. Links, focus, and anything needing action. 7.0:1 / 7.2:1. |

- **One accent.** Cobalt marks what needs the reader: links, focus rings, `FAIL`, open risk, unmet intent. Passing
  rows stay ink-on-paper. There is no red, green, or amber; state is carried by words and the accent rule.
- Theme follows `prefers-color-scheme`. No toggle.
- Hairlines are exactly `1px solid var(--rule)`. No shadows, no gradients, no rounded corners above `2px`.

### 2.3 Type

- `IBM Plex Sans` for prose and labels; `IBM Plex Mono` for hashes, paths, code, numbers in tables, and the
  wordmark. Bundled as self-hosted WOFF2 subsets with their OFL license. Fallbacks: `ui-sans-serif`,
  `ui-monospace`. **`Inter` is never used**, in any stack, at any weight.
- Scale (rem, 16px root): `0.75` meta · `0.875` table · `1` body · `1.25` section · `2` page title. Weights 400 and
  600 only. Line height 1.5 for body, 1.3 for headings. `font-variant-numeric: tabular-nums` on every number.
- Section labels are small caps via `text-transform: uppercase; letter-spacing: 0.06em; font-size: 0.75rem`.

### 2.4 Layout

- Desktop reference `1440×900`: 12-column grid, `max-width: 1200px`, `32px` gutters. Left 3 columns hold the
  sticky index (sections with counts); right 9 hold content.
- Mobile reference `390×844`: single column, `20px` side padding, index becomes a horizontal row of section
  links at the top. No horizontal page scroll; wide tables scroll inside their own container.
- Vertical rhythm on an `8px` base. Sections are separated by a full-width hairline and `48px` of space.
- Header block: wordmark `chimera / trail`, then the range (`base..head`), Intent ID, risk class, and four counts
  (risk, unmet, missing, verdicts), set as a definition list.

### 2.5 Components

- **Risk class** `R0`–`R3`: mono text in a `1px` box; `R2` and `R3` use the accent border.
- **Verdict row**: acceptance ID (mono) · criterion · `PASS`/`FAIL` · evidence link. `FAIL` rows carry a `2px`
  accent left rule and the word in accent.
- **Commit row**: short SHA · subject · Capsule (abbreviated hash, linked) · Intent. Missing trailers render as
  `—` and the row appears under Missing proof.
- **Media**: `<video controls preload="metadata">` and `<img>` with explicit width and height; captions are the
  file name and its acceptance ID.
- **Drill-down**: `<details>` elements; transcript excerpts in mono with line numbers that are anchors.
- **Bench table**: one row per cell; columns Model, Harness, Effort, Context, Pass rate, `x/K`, Wall p50, Wall p90,
  Cost. Best value per column is set in weight 600, never colored.

### 2.6 Platform rules

- Output is a static bundle: `index.html`, `trail.css`, optional `trail.js`, `media/`. Opens from disk or any
  static host.
- **Strict CSP**: `<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`. Therefore no inline
  `<style>`, no inline `<script>`, no `style=""` attributes, no third-party requests, no web fonts from CDNs.
- The page is fully readable with JavaScript disabled. `trail.js`, if present, only adds keyboard shortcuts
  (`j`/`k` between failures).
- **Motion**: none by default beyond `<details>` toggling. Under `prefers-reduced-motion: reduce` all transitions
  and smooth scrolling are off.
- Accessibility: semantic headings in order, tables with `<th scope>`, visible `2px` accent focus ring, every
  link text meaningful out of context, WCAG 2.2 AA contrast (all token pairs above exceed 4.5:1).
- No tracking, analytics, or external images. Everything the page needs is in the bundle.
