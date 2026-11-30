# chimera

Intent-driven runtime for autonomous coding agents. Every change starts from an **Intent**, runs in an isolated
**Lane**, and leaves an immutable **Capsule** of evidence that Git commits point to by trailer. The same engine
runs production work (`K=1`) and replay evaluations (`K=n`).

> **Status:** Milestones 1, 2, and 3 are implemented. M1 (evidence core): `[M1-1]` CLI skeleton, tenant-leak lint,
> Ring-0 lock; `[M1-2]` Capsules and `why`; `[M1-3]` the Ledger and pre-flight; `[M1-4]` `run` and `bench`.
> M2 (review, landing, feedback): `[M2-1]` Trail; `[M2-2]` the Forge interface and the Land MergeTrain;
> `[M2-3]` the Inlet handler and `<chimera-nit>`; `[M2-4]` the observability readiness lint.
> M3 (headless first): `[M3-1]` `--json` on every command and `chimera serve`, the same command table over HTTP;
> `[M3-2]` full traces and per-phase wall-clock timing in every Capsule; `[M3-3]` `chimera trail search`.
> The Go implementation is compiled from the Active Folio below.
>
> ```sh
> go build -o chimera ./cmd/chimera && ./chimera --help
> ```

## Active Folio

| File                                   | Role                                                         |
|----------------------------------------|--------------------------------------------------------------|
| [`PRODUCT.md`](PRODUCT.md)             | What Chimera is: doctrine, primitives, config, milestones.   |
| [`DESIGN.md`](DESIGN.md)               | How it behaves: CLI contracts, Trail and Bench report design.|
| [`folio/assets/`](folio/assets/)       | Canonical assets, e.g. the reference Trail page.             |
| [`AGENTS.md`](AGENTS.md)               | Rules for agents (and people) changing this repository.      |

## Primitives

| Primitive        | One line                                                                               |
|------------------|----------------------------------------------------------------------------------------|
| **Capsule**      | Write-once, content-addressed evidence bundle in S3-compatible storage, bound by commit trailer. |
| **Lane / Bench** | `(Intent, LaneConfig) → Capsule` in an ephemeral sandbox; Bench fans out `K` lanes over a matrix. |
| **Ledger**       | Disposable SQLite + FTS5 index with authority tiers and Git-anchored freshness.        |
| **Trail**        | Review view built from trailers: risk, unmet intent, missing proof, media, transcripts.|
| **Land**         | MergeTrain: many parallel writers, one serialized, epoch-fenced lander.               |
| **Inlet**        | Authenticated owner feedback becomes Intent; everyone else goes to a triage inbox.     |

## CLI (Milestone 1)

```sh
chimera lint tenant-leak                          # fail closed on tenant identifiers and secrets
chimera ring0 lock && chimera ring0 verify        # hash the files that judge agents; exit 1 on any change

chimera capsule pack ./out --intent folio:<sha256> --checkpoint ckpt_<ULID>   # canonical capsule.json → address
chimera capsule push ./out                        # secret gate, If-None-Match: *, SHA-256 readback
chimera capsule get sha256:<hex> --out ./copy     # download and verify every member
chimera capsule attach HEAD sha256:<hex>          # Chimera-Intent + Chimera-Capsule trailers
chimera why pkg/capsule/push.go:42                # git blame → trailers → Capsule, with HEAD-N drift

chimera ledger rebuild                            # drop the SQLite FTS5 index; replay Git and the store
chimera ledger query "readback" --tier T1         # rank: tier, then freshness, then BM25
chimera preflight pkg/capsule --failure "…"       # at most 2048 bytes of scent

chimera run --intent folio --lane default         # one lane (K=1) → Capsule; --apply commits with trailers
chimera bench --matrix bench.yaml -K 5 --html out # pass rate, x/K, wall p50/p90, cost per cell
```

## CLI (Milestone 2)

```sh
chimera trail main..HEAD                          # risk class, unmet intent, missing proof, every verdict
chimera trail main..HEAD --check                  # forge check summary: exit 0 PASS, 1 FAIL, 3 PENDING
chimera trail main..HEAD --html out               # static Trail page: no script, strict CSP, capsule media

chimera land enqueue agent/fix                    # pin the branch head in the queue (a ref, by compare-and-swap)
chimera land status agent/fix                     # exit 0 LANDED, 1 EVICTED (with the reason), 3 PENDING
chimera land run                                  # epoch fence → rebase → verify the rebased tree → CAS push

chimera lint observability ./app --strict         # health, telemetry, client error capture; exit 1 per gap
```

**Observability lint** (`pkg/obslint`) detects a web app (an `index.html` at the root or in `public/`, `static/`,
`src/`, …; a web-framework `package.json`; a worker serving assets), an edge worker (`wrangler.toml`/`.json`/`.jsonc`),
or an HTTP service (a Go, Node, or Python server; `Procfile` `web:`; `fly.toml`), then checks three invariants by
lexical rules: a `/healthz` or `/api/health` route reporting status and a release read at runtime (within 15 lines
of the route or the handler it names); `observability.enabled` (never `false` in any environment) or server errors
forwarded to a sink whose DSN comes from env (a committed DSN is a finding); and, for web surfaces, browser
`error`, `unhandledrejection`, and `securitypolicyviolation` listeners that forward events — to a same-origin
path when a strict `connect-src 'self'` applies. A library or CLI is `not-applicable`. Tests, fixtures, examples,
dependencies, and build output are not audited. The audited repository's `chimera.yaml` may waive rules by ID
(`observability.allow: [client-csp-missing]`) or opt out (`["*"]`). Rules: `health-missing`, `health-stub`,
`telemetry-missing`, `telemetry-disabled`, `sink-committed`, `client-error-missing`, `client-rejection-missing`,
`client-csp-missing`, `client-forward-missing`, `beacon-cross-origin`, and under `--strict` `unreadable` and
`truncated` (files over 4 MiB, scans over 50,000 files).

**Trail** walks `Chimera-Intent` / `Chimera-Capsule` trailers, fetches and verifies every Capsule, and reports
what needs a reader: open risk (`R0`–`R3`; Ring-0 paths are always `R3`), unmet intent and orphan proof (spec
drift against the acceptance IDs the Intent declares), commits without proof, and every verdict — never one score.

**Land** keeps its queue on the forge as refs (`refs/chimera/land/<target>/<seq>/<branch>`), so the five-method
`Forge` interface is the whole forge surface: enqueue and dequeue are `Push`es. Adapters: `github` (REST,
`net/http` only), `git` (a repository on this machine: `forge.kind: git`, `forge.dir`), and an in-memory fake
for tests. The epoch fence (`land/<repo>/epoch-<n>`) and the record of what landed or was evicted live in the
object store. A change touching Ring-0 lands only when its commits are signed by an owner.

**Inlet** is `pkg/inlet`: an `http.Handler` for `POST /v1/inlet/nit`, configured by the `inlet:` block
(`inlet.OptionsFromConfig`). `chimera serve` mounts it, behind the edge that verifies sessions; `chimera inlet
nit` sends one nit through the same handler from a terminal. Owners' nits become a `task` Intent (a Folio violation) or
join the one Folio-only branch (`chimera/folio`: debounce, daily cap, path fence, loop guard, both trailers);
everyone else is appended to a rate-limited triage inbox. [`web/chimera-nit`](web/chimera-nit/) is the
dependency-free `<chimera-nit>` element.

Every command takes `--json` and emits one object with a `schema` field. Exit codes are `0` ok, `1` error
or refused gate, `2` usage, `3` pending. `capsule write|read|verify` and `ledger status|dump` are shorthands over
the verbs above.

`store.endpoint` is an S3-compatible URL (path-style, SigV4, credentials from `CHIMERA_S3_*`) or
`file:///absolute/dir` for a local directory with the same write-once semantics. Lanes, harnesses, and verifiers
are command templates in `chimera.yaml`; see [`chimera.example.yaml`](chimera.example.yaml).

### External verification

Set a builder's `model_family` explicitly, then configure its `verifier` with `runner: external`
(or `harness: external`), `cross_family: true`, a different `model_family`, and the verifier's model.
`chimera lane` exits 3 with a JSON handoff. On the coordinator, fetch the pending Capsule, apply its
`diff.patch` to a clean checkout at `base_sha`, and compare the staged tree to `head_tree`.
Run the independent verifier against that tree, then save its report:

```json
{
  "capsule": "sha256:<address from handoff>",
  "base_sha": "<base_sha from handoff>",
  "verdicts": [
    {"id":"[M4-4]","criterion":"greeting matches","pass":true,"evidence":"Executed sh greet.sh; stdout was hello."}
  ]
}
```

Run the handoff's `settle_command` (or POST its flags to `/v1/lane/settle`). It writes a new Capsule linked
to the pending one and updates the Ledger. Settlement records failed verdicts too, returning exit 1.
Neither handoff nor settlement applies the diff to the source worktree.

## CLI and HTTP (Milestone 3)

```sh
chimera trail search --query "timed out" --json   # runs whose trace says so, each with its timing
chimera trail search --slow-over 10m              # slowest first; --phase queued|boot|execute|verify|collect
chimera trail search --anomalous --kind tool      # wall time out of proportion to the change made
chimera trail show sha256:<hex> --kind decision   # one run's trace, fetched and verified from the store

chimera --help --json                             # the command table as data (chimera.help/v1)
chimera serve --addr 127.0.0.1:8787               # every command as an endpoint; GET /healthz
curl -s localhost:8787/v1/trail/search?anomalous=true
curl -s -X POST localhost:8787/v1/run -H 'Content-Type: application/json' \
     -d '{"flags":{"intent":"folio","lane":"default","brief":"fix the retry loop"}}'

chimera inlet nit --text "…" --url https://app.example.com/   # the Inlet from a terminal
chimera inlet inbox --json                        # what was triaged, newest first
```

**Headless first.** One command table defines the command line, `--help`, `--help --json`, and the HTTP API, so
an agent can do everything a person can and neither surface can drift from the other. Every command answers
`--json` (one object with a `schema`; JSON lines for a stream). Over HTTP the body is
`{"args":[…],"flags":{…}}`, the answer is the command's `--json` byte for byte, and the exit code is the status
(`0→200`, `1→422`, `2→400`, `3→202`, also in `X-Chimera-Exit`). Commands that write nothing also answer `GET`.

| Action                         | Command line                                   | HTTP                                         |
|--------------------------------|------------------------------------------------|----------------------------------------------|
| Run a lane, a Bench            | `run`, `bench`                                 | `POST /v1/run`, `POST /v1/bench`             |
| Settle external verdicts       | `lane settle`                                  | `POST /v1/lane/settle`                       |
| Find and read runs             | `trail search`, `trail show`                   | `GET`/`POST /v1/trail/search`, `/v1/trail/show` |
| Review a range                 | `trail <base>..<head> [--check] [--html dir]`  | `POST /v1/trail`                             |
| Land (MergeTrain)              | `land enqueue`, `land status`, `land run`      | `POST /v1/land/enqueue`, `GET /v1/land/status`, `POST /v1/land/run` |
| Feedback (Inlet)               | `inlet nit`, `inlet inbox`                     | `POST /v1/inlet/nit`, `GET /v1/inlet/inbox`  |
| Lint                           | `lint tenant-leak`, `lint observability`       | `GET /v1/lint/tenant-leak`, `/v1/lint/observability` |
| Evidence                       | `capsule pack\|push\|write\|get\|read\|verify\|attach\|why` | `/v1/capsule/<verb>`             |
| State                          | `ledger index\|rebuild\|query\|status\|dump`, `preflight`, `ring0 lock\|verify`, `version` | `/v1/ledger/<verb>`, `/v1/preflight`, `/v1/ring0/<verb>`, `/v1/version` |
| Schedules                      | none: Chimera has no scheduler (`PRODUCT.md` §8) | cron or an agent calls the rows above       |

`chimera serve` listens on loopback only unless `CHIMERA_SERVE_TOKEN` is set; with it every `/v1` request needs
`Authorization: Bearer <token>`. Requests are synchronous: hanging up cancels the command. One writing command
runs at a time. `CHIMERA_SENTRY_DSN`, when set, receives server errors, screened by the secret gate.

**Traces.** Every lane's `transcript.jsonl` is its full trace: the prompt Chimera handed the harness, every
command run with its exit code and wall time, the output, the verdicts, the artifacts sealed with their hashes,
and one record per phase. A harness or verifier adds what only it knows — its own prompts, tool calls, decisions
— by appending JSON lines to `$CHIMERA_TRACE_FILE`:

```sh
printf '%s\n' '{"kind":"tool","name":"grep","input":"grep -rn backoff pkg/","output":"pkg/upload.go:41","exit":0,"wall_ms":12}' >> "$CHIMERA_TRACE_FILE"
printf '%s\n' '{"kind":"decision","text":"cap the backoff at thirty seconds"}' >> "$CHIMERA_TRACE_FILE"
```

`metrics.json` records where the wall clock went — `queued_ms + boot_ms + execute_ms + verify_ms + collect_ms =
total_ms`, measured on one clock so the sum is exact — and `scope` (files and lines changed). A lane whose total
exceeds its budget (`timing.budget` plus `timing.per_line` per changed line; `5m` and `6s` by default) is flagged
`anomaly: true`, with `dominant` naming the longest phase. An anomaly is a finding, not a verdict.

The Ledger indexes every trace record in FTS5, so `trail search` answers from the index alone: at most ten runs
with three snippets each, however long the history. The secret gate stands in front of it twice: a secret in a
trace refuses the whole Capsule before anything is stored, and the index is screened again with the current
gate, so a match is stored as `[screened: <rule>]` and never as a value.

## Configuration

All operator-specific values (owner emails, buckets, repositories, Ring-0 paths) live in `chimera.yaml` or
`CHIMERA_*` environment variables, never in this repository. See `PRODUCT.md` §3.

## License

[MIT](LICENSE).
