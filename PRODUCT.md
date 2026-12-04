# Chimera — PRODUCT

> Active Folio, part 1 of 2. This file is the specification Chimera is compiled from.
> `DESIGN.md` is part 2 (CLI and report ergonomics). Code that disagrees with the Folio is a bug in the code,
> or a Folio change that has not been written yet. Never both.

Chimera is an intent-driven runtime for autonomous coding agents. It turns an **Intent** into **Work**, and
turns every piece of Work into immutable, replayable, reviewable evidence. One engine serves production runs
and scientific evaluation; the only difference between them is `K`.

Chimera is MIT-licensed, public, and tenant-neutral. Everything that identifies an operator lives in runtime
configuration, never in this repository.

---

## 0. Doctrine

1. **Intent is the root unit.** Nothing runs without one. Every commit, Capsule, Trail, Bench result, and proof
   resolves back to exactly one Intent.
2. **Git is the source of truth for code; the object store is the source of truth for evidence.** Everything
   else (the Ledger, Trail pages, Bench tables) is derived and rebuildable. Losing a derived artifact costs
   compute, never knowledge.
3. **Fail closed.** A gate that cannot decide refuses. A secret scanner that cannot read a file blocks the upload.
   A verifier that crashes is a failed verifier.
4. **Zero tenant hardcoding.** No operator name, email, domain, bucket, account ID, repository list, or path
   appears in code, tests, fixtures, docs, or the Folio. Tests use `example.com`, `acme`, and generated values.
5. **Measure before adding machinery.** No vector search, no embeddings, no learned ranking until exact lookup
   plus FTS5 has measurably missed on a Bench. Context policy is itself a Bench variable.
6. **Deep modules, small surfaces.** Each primitive below hides a hard problem behind a few verbs. Adding a verb
   requires a Folio change.
7. **Headless first.** An agent is the first user. Every action Chimera has is a command that answers `--json`,
   and every command is an HTTP endpoint with the same answer. No workflow exists only in a page.

---

## 1. Intent

An Intent is a content-addressed statement of what should be true.

| Kind     | Source bytes                                                                    | ID                         |
|----------|---------------------------------------------------------------------------------|----------------------------|
| `folio`  | `PRODUCT.md`, `DESIGN.md`, and `folio/assets/**` at a commit                    | `folio:<sha256-hex>`       |
| `task`   | An accepted task manifest (`task.yaml`: brief, target repo, base SHA, verifier) | `task:<sha256-hex>`        |

- The hash is SHA-256 over a canonical manifest: one line per source file, sorted by path,
  `<path>\x00<git-blob-sha>\n`. Task manifests hash their canonical YAML bytes directly.
- An Intent carries **acceptance IDs** (`[M1-2]`, `[AUTH-3]`, …). Verifiers report verdicts against those IDs.
  An acceptance ID with no passing verdict is **unmet intent**.
- Every commit Chimera authors carries two trailers, in this order:

  ```text
  Chimera-Intent: folio:9c1e…(64 hex)
  Chimera-Capsule: sha256:4b7a…(64 hex)
  ```

  Trailers are the *only* binding between Git and evidence. Chimera never writes evidence into Git: no notes
  refs, no shadow branches, no checked-in databases.

---

## 2. The six primitives

### 2.1 Capsule — the single immutable evidence atom

A Capsule is a write-once, content-addressed bundle in an S3-compatible object store:

```text
cas/sha256-<hex>/
  capsule.json            # the address: <hex> = sha256(canonical bytes of this file)
  transcript.jsonl.zst    # agent transcript, zstd
  diff.patch              # base_sha..result, git format
  verdicts.json           # [{id, criterion, pass, evidence}] keyed by acceptance ID
  metrics.json            # wall_ms, usage, cost_usd; timing and scope (§2.7)
  proof/*                 # screenshots, video, logs, coverage
```

- `capsule.json` lists every other member with `{path, sha256, size}`, plus `intent`, `checkpoint`, `repo`,
  `base_sha`, `lane` (the full LaneConfig), `started_at`, `ended_at`, and `tags`. Canonical form: UTF-8, keys
  sorted, no insignificant whitespace, no trailing newline.
- **No hash cycles.** A Capsule never contains the SHA of the commit that references it. At lane start Chimera
  allocates an opaque **checkpoint ID** (`ckpt_<ULID>`); transcripts and logs refer to the checkpoint, the sealed
  Capsule records it, and the commit records the Capsule hash. Arrows point one way: commit → Capsule → checkpoint.
- **Write protocol.** (1) Secret gate scans every byte; any finding aborts before the first network request.
  (2) Members upload first, `capsule.json` last; `capsule.json` is the commit point. (3) Every PUT sends
  `If-None-Match: *`. (4) Every PUT is followed by a GET and SHA-256 comparison. A `412` is success only if the
  readback hash matches; a mismatch is a fatal integrity error.
- **Secret gate.** Built-in rules (cloud access keys, forge tokens, chat tokens, PEM private keys, JWTs,
  high-entropy values assigned to `key|secret|token|password` names) plus configured secrets, the tenant
  terms for the runtime, and the optional tenant denylist (§3). Findings report `member:line:col rule-id` and never the
  matched value. There is no silent redaction; redaction is an explicit, recorded step before packing. JSON is
  read as well as scanned: a string whose escapes hide it from the bytes (a secret holding `\`, `"`, or `&`) is
  scanned as decoded, in every transcript line and every JSON member.
- **Provenance.** `chimera why <file:line>` runs `git blame --porcelain` for that line, parses the commit's
  trailers, fetches the Capsule, and prints Intent, Capsule, lane, and the verdicts covering that file.

### 2.2 Lane and Bench — one engine for production and replay evaluation

A **Lane** is `(Intent, LaneConfig) → Capsule` on an isolated, ephemeral sandbox.

```text
LaneConfig = {
  harness, model, reasoning, system_prompt, prompt,
  skills[], mcps[{name, command | url, args?, env_refs?}], tools[],
  sandbox: {runner, environment, creds[], network_policy, ttl_sec},
  context_policy, verifier, fallbacks[]
}
context_policy ∈ { none, push, push+pull }
```

- Every production run is a Bench of `K=1`. `chimera run` and `chimera bench` share one code path.
- `Runner` is the only sandbox abstraction. It provisions a workspace at `(repo, base_sha)`, executes the
  harness command, executes the verifier, collects artifacts, and tears down. Adapters: `local` (temporary git
  worktree, for development and tests) and `boat` (remote ephemeral sandbox via its CLI). The Boat runner
  streams a compressed Git archive and scratch-file contents over non-interactive SSH stdin, without SFTP.
  The checkout is seeded only after the archive upload succeeds. Scratch files can be read back using their
  relative paths, including nested paths. Harness and verifier are command templates from config;
  Chimera does not embed any agent.
- **Worktree-free lanes.** `chimera lane` and `chimera run` need no local checkout. They provision from the
  forge when `--remote` is passed, when `--repo` is a clone URL, when run outside a Git work tree, or when
  `--repo owner/name` differs from the checkout's `origin`. `--base` (default `HEAD`) is resolved with
  `git ls-remote`; a full SHA is used as given. Inside a matching checkout without those, the lane provisions
  from the checkout exactly as before. The clone URL is `https://github.com/<repo>.git`, or the host of
  `forge.api`. The forge token is sent only to that URL and only to Git on the Chimera host, as an HTTP
  header in the environment, never in argv, config, or a sandbox. `local` clones privately at `base_sha`;
  `boat` fetches `base_sha` inside the sandbox, using its named environment's credentials, and seeds the
  checkout as an uploaded archive would. A base that is not on the remote yields no Capsule. `--intent folio`
  and `--apply` need a checkout and exit 2. `run --json` reports `source: local | remote`.
- **Proof capture.** Files a harness or verifier writes under `$CHIMERA_OUT/proof/` (also
  `$CHIMERA_PROOF_DIR`, `{{.ProofDir}}`) become Capsule members `proof/<path>`. Chimera streams them
  uncapped over SSH stdout. The sandbox never receives store credentials. Each file is screened before it is
  sealed: a regular file, a visible path of at most 200 bytes, not a lane-reserved name, and no name that
  suggests key material. Its extension must be on an allowlist (`md txt log json jsonl csv png jpg jpeg gif
  webp mp4 m4v mov webm pdf`), and its content must match: UTF-8 without NUL for text, the format signature
  for media. It must also pass the runtime secret gate and stay within bounds (64 files, 64 MiB each, 192 MiB
  in total). Every refused file becomes a transcript note with the reason, never its content. Kept files then
  pass the push gate, conditional PUT, and readback hash like every other member. `run --json` lists them as
  `proof` (`path`, `sha256`, `size`, `uri`) and `proof_uris`.
- `effort`, `skill`, and top-level `runner` remain compatible aliases. The expanded spec is screened as
  decoded data before provisioning, including nested verifiers and fallback overrides. Credential and MCP
  environment references are names only, never embedded values.
- The **verifier** can be a command string or a nested LaneConfig. It judges the harness's resulting tree
  and writes `verdicts.json`; otherwise its exit code becomes a criterion. A timeout fails. With
  `cross_family: true` the nested spec must have a different model family. Set `model_family` explicitly
  or use a model identifier whose first segment (before `-`, `/`, `:`, `.`, or `_`) names its family.
- Harnesses read the canonical spec from `CHIMERA_LANE_FILE` (also `{{.LaneFile}}`). Harness adapters
  receive `{{.SystemPromptFile}}` (`system.md`), `{{.SystemPrompt}}` (text), `{{.SkillsDir}}`
  (containing a JSON list of skill references in `manifest.json`), `{{.MCPConfigFile}}` (a JSON list of MCP
  definitions, using only `env_refs` for credentials), and `{{.Tools}}` (a list). The adapter resolves and
  applies these references; Chimera does not install tools or skills.
- Named sandbox environments provide credentials; the spec identifies references, not a selective grant
  within an environment. Choose an environment configured with only the intended credentials. Without one,
  Boat uses `--no-env`, not the account's default environment. Boat uses a 3600-second TTL unless specified,
  takes no snapshots, and issues `delete --yes` for the returned sandbox ID even on cancellation. Local worktrees cannot enforce those bindings or restrict the network. A
  nested agent verifier is terminal and shares the builder's sandbox so it can judge the resulting tree,
  except for an external verifier.
- Fallbacks replace top-level fields in order, each on a fresh checkout. A harness signals retry on
  quota (exit 75) or refusal (exit 77), even if tearing down that attempt also reports an error. A plan that
  can hand off to an external verifier stops instead if teardown fails. The Capsule records the effective attempt.
- `chimera bench --matrix <file>` freezes fixtures `(repo, base_sha, task_brief, verifier)` and fans out `K`
  identical-start lanes over the cross product of any LaneConfig axes. Every lane is a tagged Capsule
  (`bench:<id>`, `cell:<hash>`, `k:<n>`). Supply a verifier on the lane or fixture, not both.
- **[M4-2] Runtime profiles.** `profiles.<name>` binds `object_store`, `forge`, `sandbox`, and a named
  default `lane`. Optional `fallbacks` replaces that lane's retry waterfall; optional `land` owns its
  landing defaults. Profile names are lowercase alphanumeric segments joined by hyphens. Select with
  `--profile <name>`; unknown or incomplete selections exit 2. Profiles replace endpoint, credential and
  sandbox bindings, not merge with ambient defaults. This also applies to every fallback. Ledger files are
  namespaced by profile. Harness and verifier definitions remain shared operator configuration.
- For `acme-a`, credentials come only from `CHIMERA_PROFILE_ACME_A_` plus `S3_ACCESS_KEY_ID`,
  `S3_SECRET_ACCESS_KEY`, optional `S3_SESSION_TOKEN`, `FORGE_TOKEN`, or `BOAT_API_KEY` as required by the
  adapter. Boat runs with its own CLI home; optional scoped `BOAT_API_URL` and `BOAT_ORG` select its endpoint
  and wallet. Configure distinct backing stores, forges and Boat environments for independent tenants.
  Profiles route trusted automation, not untrusted callers.
- **[M4-4] External cross-family verification.** A nested verifier can set `runner: external` or
  `harness: external`. It is terminal, provisions no sandbox, and requires `cross_family: true` and explicit,
  different `model_family` values for builder and verifier. `chimera lane` and `chimera run` use the configured
  builder runner. After a successful builder, Ring-0 check, and teardown, the run stores the builder Capsule
  tagged `verifier:pending_external` and exits 3 with a JSON handoff. It contains the base commit, post-image
  Git tree, verifier config, brief, Capsule address, and exact settle command, including an explicit
  `--config` path and selected `--profile` when supplied. The command arguments, brief, and Capsule use
  the same runtime secret gate (§3); the profile selector gets no separate exception. `--apply` does not
  apply pending work. Bench matrices do not accept external verifiers.
- The coordinator fetches the Capsule and reviews the diff applied at its exact base. It submits
  `chimera lane settle --capsule <address> --verdicts <file>` with a JSON report
  `{capsule, base_sha, verdicts:[{id, criterion, pass, evidence}]}`. Both bindings must match the verified
  pending Capsule. The report must contain at least one criterion; every row has a unique nonblank ID, a
  nonblank criterion and evidence string, and an explicit boolean decision. Reports are limited to 1 MiB. The operator is responsible for
  running the declared independent verifier; the handoff does not authenticate a model or attest its identity.
- Settlement scans the report and seals a new `verifier:settled_external` Capsule containing the original
  evidence, verdicts, and the bound report under `proof/external-verdict.json`. It indexes the new address in
  the local Ledger without modifying the pending parent or any Git history. Replaying identical verdicts
  returns the same address; differing reports remain independently addressable. The result exits 0 if all rows
  pass, 1 if any fail or a gate refuses. `POST /v1/lane/settle` is the same command via HTTP.
- **Experiment Corpus.** The set of all Capsules is the corpus. It is append-only and populated by ordinary work
  and controlled experiments alike; there is no separate eval store.
- **Cost** is computed from harness-reported token usage and the price table in config. If usage is not
  reported, cost is `null` — never estimated.

### 2.3 Ledger — a disposable index over the object store

The Ledger is a SQLite database (Cloudflare D1 in hosted mode) with FTS5. It is derived, rebuildable, and
never committed to Git.

- **Sources.** T0 documents are read from the Git tree; everything else is replayed from Capsule manifests.
  `chimera ledger rebuild` drops the database and reconstructs it from those two sources alone.
- **Authority tiers.** Ranking is tier first, freshness second, BM25 third. A lower tier never outranks a
  higher one.

  | Tier | Contents                                                             |
  |------|----------------------------------------------------------------------|
  | `T0` | Live code, the Folio, owner rulings (`folio/rulings/*.md`) at `HEAD` |
  | `T1` | Verified evidence: Capsules with verdicts, Bench results             |
  | `T2` | Distilled claims; each must cite a `T0` or `T1` source               |
  | `T3` | External or unverified material                                      |

- **Anchors, not calendars.** Every entry is anchored to `path@blob` or `<commit>`. Freshness is mechanical: an
  entry is `fresh` when the blob at `path` on `HEAD` still equals its anchor; otherwise `drift = N` where `N` is
  the number of commits that touched `path` since the anchor. Wall-clock age never affects ranking.
- **Traces.** Every Capsule with a transcript also yields one `traces` row (its run, with timing and scope) and
  one FTS5 row per trace record (§2.7). They are derived like everything else: dropped and replayed by `rebuild`,
  and part of the canonical dump.
- **Supersession.** An entry may declare `supersedes: <entry-id>`. Superseded entries are excluded from
  pre-flight and ranked last in queries unless `--include-superseded` is passed.
- **Pre-flight.** `chimera preflight --repo R --paths P… [--failure <text>]` emits at most 2048 bytes of scent:
  the highest-authority, freshest entries for the target paths and the normalized failure signature (digits,
  hex runs, temp paths, and timestamps stripped, then hashed). Same inputs and same Ledger produce
  byte-identical output.

### 2.4 Trail — the review view that replaces passive diffs

`chimera trail <base>..<head>` walks commit trailers and renders the evidence, not just the diff.

- Resolves every commit's Intent and Capsule; commits without trailers are listed as **missing proof**.
- Computes a **risk class** `R0`–`R3` from blast radius: config risk globs (Ring-0 paths are always `R3`), files
  and packages touched, lines changed.
- Runs **spec drift**: acceptance IDs in the Intent with no passing verdict (unmet intent), and verdicts that
  cite acceptance IDs the Intent no longer contains (orphan proof).
- Emits a concise forge check summary and a static HTML Trail page (see `DESIGN.md`): open risk, unmet intent,
  missing proof, watchable media, one-click drill-down to transcript lines. Failures are never folded into a
  single score.
- Squash and rebase preserve trailers: the lander writes the union of all source commits' trailers, de-duplicated
  and in original order.
- `trail` is also the noun for the traces behind the evidence: `chimera trail search` finds runs by what their
  traces say and where their wall clock went; `chimera trail show <capsule>` loads one trace (§2.7).

### 2.5 Land — MergeTrain: many writers, one lander

`N` agents author on independent branches concurrently. Exactly one serialized critical section lands them.

```text
loop:
  c        ← next queued change (FIFO)
  base     ← Forge.Head(target)
  rebased  ← rebase c onto base          # conflict → evict c, continue
  verdict  ← verify(rebased) in a Lane   # verify the tree that will land, not the tree that was authored
  Forge.Push(target, old=base, new=rebased)   # compare-and-swap; stale → retry from rebase
```

- **Epoch fence.** A lander acquires epoch `n` by writing `land/<repo>/epoch-<n>` with `If-None-Match: *`. Only
  the holder of the highest epoch may push; the Forge compare-and-swap is the final fence.
- **Eviction is immediate.** A conflicted or failing change returns to its owning branch with the reason; the
  queue never stalls on it.
- **Forge** is the entire forge surface, five methods; GitHub is the first adapter, bare Git and Forgejo follow:

  ```go
  type Forge interface {
      Head(ctx context.Context, ref string) (SHA, error)
      Push(ctx context.Context, ref string, old, new SHA) error // ErrStale when ref != old
      Queue(ctx context.Context, target string) ([]Change, error)
      Report(ctx context.Context, sha SHA, check Check) error
      Notify(ctx context.Context, c Change, msg string) error
  }
  ```

### 2.6 Inlet — authenticated feedback becomes Intent

One endpoint, `POST /v1/inlet/nit`, and one web component, `<chimera-nit>`.

- **Owners** are identified by an edge-verified JWT/OIDC token whose verified email is in the tenant's
  `owner_emails`. An owner nit is classified:
  - *violates the existing Folio* → a `task` Intent referencing the violated clause (a reconcile order); the
    Folio stays unchanged and crisp.
  - *new or changed intent* → coalesced into the **one** open Folio-only PR per repo. Guards: debounce window,
    daily cap, path fence (only `PRODUCT.md`, `DESIGN.md`, `folio/**`), and an origin loop guard (nits raised
    from Chimera's own previews or bot actors are dropped).
- **Everyone else** writes only to a rate-limited triage inbox. Unauthenticated input triggers zero model calls
  and zero compute beyond the append.
- `<chimera-nit>` is a dependency-free custom element (≤ 8 KB gzipped) that captures URL, selector, viewport, and
  text. It holds no credentials; the edge session does.
- The element is one client of the endpoint, not the only one. `chimera serve` mounts the endpoint when the
  `inlet` block is configured (and refuses to start on half of one). `chimera inlet nit --text …` sends one nit
  through the same handler in process: an owner by the edge token in `CHIMERA_INLET_TOKEN`, anyone else to triage.
  Its flags are the payload's fields — `--url`, `--selector`, `--viewport-w`, `--viewport-h`, `--dpr` — so a nit
  says the same from a terminal as from the element, and `GET /v1` lists its route, `POST /v1/inlet/nit`, with
  the body it takes (`chimera.nit/v1`).
  `chimera inlet inbox` reads the triage inbox, newest first; it prints bodies as received and acts on none.

### 2.7 Trace — what every run did, and where its time went

Trace is not a seventh primitive. It is the Capsule's transcript, made complete; the Ledger's index of it; and
two Trail verbs that read it. Nothing about a run lives anywhere a Capsule does not.

- **Records.** `transcript.jsonl` is one trace record per line, each with `seq`, `checkpoint`, `event`, and the
  `step` that produced it. Chimera records what it observed: `start`, `exec` (argv, exit, wall time), `output`,
  `verdict`, `artifact` (path, SHA-256, size of what it sealed), `phase`, `end` — and `prompt`, the prompt it
  handed the harness, word for word. A harness or verifier reports what only it knows by appending JSON lines
  to `$CHIMERA_OUT/trace.jsonl` (also `$CHIMERA_TRACE_FILE`):

  ```text
  {"kind":"prompt","text":"…"}
  {"kind":"tool","name":"grep","input":"…","output":"…","exit":0,"wall_ms":12}
  {"kind":"decision","text":"…"}   {"kind":"artifact","path":"…","text":"…"}   {"kind":"note","text":"…"}
  ```

  Those join the transcript in order, attributed to `step: harness` or `step: verifier`: claims, recorded as
  given. The verifier's records are whatever the file holds beyond what the harness left; if the verifier
  rewrote the file instead, every record in it is the verifier's and the transcript says so. `input` and
  `output` may be any JSON. At most 2000 reported records per lane and 16 KiB per field; a line that is not a
  record (not JSON, or JSON with no `kind`), a record past the bound, and bytes cut from a field are each said
  in the transcript, never dropped silently. An unknown `kind` is kept as a `note` that names it.
- **Timing.** `metrics.json` carries `timing`, integer milliseconds measured at four boundaries of one clock, so
  the five phases sum to the total exactly:

  | Phase        | From → to                                                                      |
  |--------------|--------------------------------------------------------------------------------|
  | `queued_ms`  | the work was requested → the lane began provisioning                           |
  | `boot_ms`    | provisioning the sandbox → the harness is about to start                       |
  | `execute_ms` | the harness, from its start to the moment its process exits                    |
  | `verify_ms`  | fetching the harness's trace, the verifier, and reading its verdicts and trace |
  | `collect_ms` | the diff, the Ring-0 check, usage, the transcript, every member → sealed       |
  | `total_ms`   | the sum; `wall_ms` is `total_ms − queued_ms`                                   |

  "Requested" is when the command was given: for `run`, the invocation; for a lane of a Bench, when the Bench
  was accepted (lanes run in order, so later lanes wait); for a landing, when the lander started; over HTTP,
  when the request arrived (a write waits its turn). The clock stops once the transcript is serialized and
  every member written and hashed; only the timing itself — the phase records and `metrics.json`, a few hundred
  bytes that cannot hold their own duration — is appended after it (a second zstd frame of the transcript) as
  the Capsule is sealed. Sandbox teardown happens after the Capsule is sealed and is not in it.
- **Scope and anomaly.** `metrics.json` also carries `scope: {files, lines}`: the files the lane's diff touches
  and the lines it adds or deletes. A lane's **budget** is `timing.budget` of wall time before any change plus
  `timing.per_line` for every changed line (defaults `5m` and `6s`). `timing.budget_ms` records the budget the
  lane was judged against, `timing.anomaly` is `true` when `total_ms` exceeds it — wall time out of proportion
  to scope — and `timing.dominant` names the longest phase either way, so a slow run says where to look. An
  anomaly is a finding about time, never a verdict: it does not fail a lane.
- **Screened before storage, twice.** The secret gate scans the transcript like every other member: a secret
  in a harness's output or in its trace file refuses the whole Capsule before the first request (§2.1), so it
  is never stored and never indexed. And because a gate's terms grow, the Ledger screens again with the gate
  of the day before anything a Capsule says enters the index: a trace record it matches is indexed as
  `[screened: <rule-ids>]` and counted in `screened`, and so is a matching line of a verdict or a claim in
  `entries`. `trail show` applies the same screen to the records and verdicts it prints, and `trail search`
  does not echo back a query or repository name that is itself secret-shaped. Screening reads text as it reads, not
  as JSON encodes it — and a field that is itself JSON (a tool's structured input or output) is opened and read as
  decoded at every depth, at push and in the Ledger alike; one cut at the 16 KiB field bound is no longer JSON, and
  every string it still holds, the one the cut runs through included, is read as decoded all the same. A Bench keeps
  what a lane said only once its Capsule is stored: a lane the gate refused shows in the report, HTML or JSON, as
  missing proof with its reason and nothing more. The Capsule stays immutable; the index and the output hold rule
  IDs, never values.
- **Search on demand.** `chimera trail search [text] [--query text] [--kind k] [--slow-over d] [--phase p]
  [--anomalous] [--repo r] [--limit n]` reads the index only — no Capsule is fetched. Every word of the text
  must appear in one record. `--slow-over` keeps runs whose `--phase` (default the total) took longer than a
  duration (`90s`, `2m`; a bare number is milliseconds); `--anomalous` keeps runs over budget. Each run in the
  answer carries its timing and scope and at most three matching records as snippets; `total` and `matches`
  say how much more there is. Order: slowest first when the search is about time, newest first otherwise,
  ties by address. `chimera trail show <capsule> [--kind k]` fetches and verifies one Capsule and prints its
  whole trace. An agent searches a year of runs and reads one, without holding any of them in context.

### Ring-0 policy lock

Ring-0 is the set of files that judge agents: verifiers, gates, CI policy, `chimera.yaml` schema, and this
policy itself. The paths are config globs; their SHA-256 hashes live in `.chimera/ring0.lock`.

- `chimera ring0 verify` exits `1` if any Ring-0 file differs from the lock.
- A change touching Ring-0 or the lock lands only with explicit owner approval (an owner review on the forge or
  an owner-signed commit). Lanes run with Ring-0 paths read-only.

---

## 3. Configuration and tenancy

All tenant state is declarative runtime config. Precedence: flags > `CHIMERA_*` env > `chimera.yaml`
(`./chimera.yaml`, then `$XDG_CONFIG_HOME/chimera/chimera.yaml`). Public repositories commit only
`chimera.example.yaml`.

```yaml
# chimera.example.yaml — placeholder values only
tenant:
  owner_emails: [owner@example.com]
  repos: [acme/widget]
  denylist_file: ~/.config/chimera/denylist.txt   # extra private terms, one per line, never committed
store:
  endpoint: https://s3.example.com
  bucket: acme-capsules
  region: auto
ledger:
  path: ~/.local/state/chimera/ledger.db
ring0:
  paths: [".github/workflows/**", "verify/**", ".chimera/**"]
runners:
  local: {}
  boat: { command: boat }
harnesses:
  example-agent: { command: ["example-agent", "--prompt-file", "{{.PromptFile}}"] }
prices:
  example-model: { input_per_mtok: 1.00, output_per_mtok: 4.00 }
timing:
  budget: 5m          # wall time a lane may take before any change; longer is an anomaly (§2.7)
  per_line: 6s        # added to the budget per changed line
```

- Secrets come only from env (`CHIMERA_S3_ACCESS_KEY_ID`, `CHIMERA_S3_SECRET_ACCESS_KEY`, `CHIMERA_FORGE_TOKEN`,
  `CHIMERA_SERVE_TOKEN`, `CHIMERA_INLET_TOKEN`, `CHIMERA_SENTRY_DSN`). A config file containing a secret-shaped
  value is a load error. Every one of them is a gate term, and none is passed to a harness, a verifier, or a
  classifier.
- Local harnesses, verifiers, and classifiers do not inherit `CHIMERA_PROFILE_*` or `BOAT_API_KEY`.
  The Boat control-plane CLI uses only its configured credentials when a profile is selected.
- The runtime gate excludes the selected profile as a source of forbidden profile names, forge
  repository identifiers (`owner/name`), derived forge owners, and object-store bucket names. Those
  terms remain forbidden when supplied by any other profile, even if shared with the selected profile.
  Lane configs, task briefs, and repository names are screened before provisioning. The same gate
  screens handoffs and Capsules, including their artifacts.
- Ambient and configured profile secrets remain gate terms, including with a file store and Git
  forge. All store endpoint hosts, other tenant values in the loaded runtime config, the explicit
  denylist, and built-in rules still apply.
- `chimera lint tenant-leak` audits all profile identities, including the selected profile's bucket.
  With no selected profile, both runtime screening and audit include all configured profiles.

---

## 4. Implementation constraints

- Go 1.23+, one module, one binary: `cmd/chimera`. `go vet ./...` and `go test ./...` are clean.
- Layout: `cmd/chimera` (entry only) · `internal/cli` (commands, output, exit codes, the HTTP server) · `pkg/config` ·
  `pkg/secretscan` · `pkg/objstore` (S3 SigV4 client + loopback fake) · `pkg/gitx` (trailers, blame) ·
  `pkg/capsule` · `pkg/ledger` · `pkg/lane` · later `pkg/trail`, `pkg/land`, `pkg/forge`, `pkg/inlet`,
  `web/chimera-nit`.
- Dependencies, exhaustively: the standard library, `modernc.org/sqlite` (pure Go, FTS5, no cgo),
  `github.com/klauspost/compress/zstd`, `gopkg.in/yaml.v3`. No cloud SDKs; SigV4 is implemented and tested
  against the published AWS signing test vectors. Adding a dependency is a Folio change.
- Git is invoked as the `git` binary; no Git libraries.
- Tests never touch the network. Object store tests use the in-process fake; Runner tests use `local` or a fake Boat CLI.
- Each test that proves an acceptance criterion names it: `TestM1_2_PutIsWriteOnce`.

---

## 5. Milestone 1 — evidence core (target: first reconciler pass)

M1 ships a working, tested CLI. Each item is done when its listed tests pass and the commands work against a
real Git repository and the loopback object store fake.

**[M1-1] Module, CLI skeleton, tenant-leak lint, Ring-0 verify.**
- `go.mod` (Go 1.23), `cmd/chimera`, `internal/cli` implementing the conventions in `DESIGN.md` (`--json`,
  exit codes `0/1/2/3`, no ANSI off-TTY). `chimera version --json` prints module version and VCS revision.
- `chimera lint tenant-leak [paths…]` scans tracked files (`git ls-files`) or the given paths against the secret
  gate rules, the loaded tenant values, and the denylist file. Matching is case-insensitive at word boundaries.
  Exits `1` on any finding, printing `path:line:col rule-id` without the matched value. Exits `1` if the
  denylist file is configured but unreadable.
- `chimera ring0 lock|verify` per the Ring-0 section.
- Tests: a fixture repo seeded with a generated tenant term fails; the same repo clean passes; output never
  contains the term; binary files are scanned; unreadable denylist fails closed.

**[M1-2] `pkg/capsule` and `chimera capsule pack|push|get|attach|why`.**
- `pack <dir> --intent <id> --checkpoint <id>` builds canonical `capsule.json` and prints the address.
- `push <dir>` runs the secret gate, uploads with `If-None-Match: *`, reads back and verifies every member.
- `get <sha256:hex> [--out dir]` downloads and verifies every member hash.
- `attach <commit> <sha256:hex> --intent <id>` adds both trailers (via `git interpret-trailers`) to `HEAD` or
  rewrites the named unpushed commit; refuses if the Capsule is not in the store.
- `why <file:line>` resolves blame → trailers → Capsule.
- Tests against the loopback fake (which verifies SigV4 signatures): two concurrent pushes of one Capsule
  produce exactly one write and two successes; a fake that corrupts a stored member makes `push` and `get`
  fail; a secret in `transcript.jsonl.zst` aborts with zero requests reaching the fake; `pack` is deterministic
  across runs and machines; `why` resolves a line committed with trailers and exits `1` on a line without them.

**[M1-3] `pkg/ledger` and `chimera ledger index|query|preflight|rebuild`.**
- Schema: `entries(id, tier, kind, repo, path, anchor, intent, capsule, supersedes, body)`, FTS5 table over
  `body` and `path`, plus `lanes(capsule, bench, cell, k, model, harness, effort, context_policy, pass_rate,
  wall_ms, cost_usd)`.
- `index` adds the current Git tree's T0 documents and any new Capsules. `query <text> [--tier] [--path]`
  ranks tier → freshness → BM25. `preflight` per §2.3. `rebuild` drops and replays.
- Tests: tier ordering holds even when a lower tier has a better BM25 score; editing an anchored file marks the
  entry `drift=1`; superseded entries are excluded from pre-flight; pre-flight never exceeds 2048 bytes and is
  byte-stable; **drop-and-rebuild equivalence**: incremental `index` and `rebuild` produce identical
  `ledger dump --canonical` SHA-256.

**[M1-4] `pkg/lane` and `chimera run` / `chimera bench`.**
- `Runner` interface with `local` and `boat` adapters; `local` is fully tested, `boat` is tested with a fake
  `boat` executable on `PATH`.
- `run --intent <id> --lane <name>` executes one lane and produces a Capsule (and, with `--apply`, a commit
  carrying both trailers in the current repo).
- `bench --matrix <file> [-K n]` fans out lanes over frozen fixtures and prints a table per cell: Criterion
  Pass Rate, all-criteria pass count `x/K`, Wall Time p50/p90, Cost (or `—` when unknown). `--json` emits the
  same rows. Every lane's Capsule is tagged and indexed.
- Tests: a fixture task whose verifier passes only for one harness yields pass rates `1.00` and `0.00` for the
  two cells; all `K` lanes start from the same `base_sha` and tree; a harness that times out produces a Capsule
  with a failing verdict, not a missing one; `run` equals `bench -K 1` on the same inputs.
  A worktree-free lane starts from the exact remote `base_sha`, with the same tree and diff as a local lane,
  on `local` and `boat`. It leaves no worktree and sends no forge token to the sandbox. Proof files survive
  past the output cap. Hidden files, symlinks, off-allowlist types, mismatched content, secrets, and files
  past the bounds are refused and noted.

---

## 6. Milestone 2 — review, landing, feedback

**[M2-1] Trail.** `pkg/trail` and `chimera trail <base>..<head> [--html dir] [--check]`: trailer walk, risk class,
spec drift, missing proof, forge check summary, and the static HTML Trail and Bench pages specified in
`DESIGN.md`. Tests: golden HTML for a fixture history; a commit without trailers appears under missing proof;
squash preserves the trailer union.

**[M2-2] Land.** `pkg/forge` (the five-method interface; GitHub adapter; in-memory fake) and `pkg/land`
(`chimera land enqueue|status|run`). Tests against the fake forge: `N` concurrent branches land serially with
every landed tree verified post-rebase; a conflicting change is evicted while the next lands; a stale CAS
retries; two landers never both push within one epoch.

**[M2-3] Inlet.** `pkg/inlet` (`POST /v1/inlet/nit`, edge JWT verification against configured issuer and
`owner_emails`, reconcile-vs-Folio routing, coalesced Folio-only PR with debounce, daily cap, path fence, loop
guard; triage inbox for everyone else) and `web/chimera-nit`. Tests: an unsigned or non-owner token never
reaches the classifier; the daily cap holds; a nit from a Chimera preview origin is dropped; a Folio-only PR
never touches paths outside the fence.

**[M2-4] Observability & Auto-Triage Readiness (`chimera lint observability`).**
- Every deployed web, worker, or service repository reconciled or landed by Chimera is observable by default,
  without per-project instructions: a production failure reaches the operator's sink carrying enough identity
  to be triaged automatically.
- `chimera lint observability [<dir>] [--strict] [--json]`, under the existing `lint` noun, deterministically
  audits a repository (`<dir>`, default the current directory) whenever a web app, worker, or HTTP service
  surface is detected. It exits `0` reporting `not-applicable` on a pure library or CLI, and on a repository
  explicitly opted out in `chimera.yaml` under `observability.allow`. Three baseline invariants:
  1. **Health & release identity.** A real `/healthz` or `/api/health` route returning runtime and release
     status, not a hardcoded stub.
  2. **Production telemetry & server error capture.** Worker or service observability configuration (for
     example `observability.enabled` on an edge worker), or structured server-side error and exception
     forwarding wired to an operator-configured sink. The sink's DSN or endpoint is supplied solely by runtime
     env and is never committed.
  3. **Client error & CSP capture (web surfaces).** Browser `error`, `unhandledrejection`, and
     `securitypolicyviolation` listeners forwarding scrubbed events, preferring a same-origin beacon endpoint
     when a strict `connect-src 'self'` CSP applies. Zero external browser dependencies are required.
- An unmet invariant exits `1`, printing `path:line:col rule-id` per finding or, with `--json`, structured
  `chimera.lint/v1` findings. With `--strict` the audit fails closed: an unreadable directory or file, or a
  truncated scan, exits `1` the same way.
- Zero new Go dependencies: the standard library only, per §4.
- Tests (`TestM2_4_*`): a passing web+worker repo, including the same-origin beacon pattern, exits `0`; a repo
  missing health, telemetry, or CSP forwarding exits `1`; a pure CLI library exits `0` (`not-applicable`); an
  `observability.allow` opt-out is honored; an unreadable directory or file fails closed under `--strict`.

---

## 7. Milestone 3 — headless parity and traces

**[M3-1] Agent parity: one command table, two surfaces.**
- Every command answers `--json` with one object carrying a `schema` (JSON lines for a stream), including the
  commands that write: `ring0 lock`, `capsule pack|push|write|attach`, `ledger index|rebuild`. Without the flag
  they print what they always printed. `--help --json` emits the command table itself as `chimera.help/v1`:
  every command's arguments, flags, whether it writes, and its HTTP route.
- `chimera serve [--addr host:port]` serves that table per `DESIGN.md` §1.6. It has no handlers of its own: a
  request becomes an invocation of the same code a terminal reaches, so the two surfaces cannot drift apart.
  `GET /healthz` reports status and the running release. With `CHIMERA_SENTRY_DSN` set, a server error is
  forwarded to that sink, screened by the gate; the repository passes its own `chimera lint observability`.
- The Inlet is reachable headlessly: mounted by `serve`, and as `chimera inlet nit` and `chimera inlet inbox`
  (§2.6).
- There is no schedule primitive to expose, and none is added (§8).
- Tests (`TestM3_1_*`): every command but `serve` has `--json` in its table row and each writing command
  answers one object; `--help --json` equals the table; every table row is an endpoint and nothing else is;
  for a set of commands the HTTP body is byte-identical to the command line's `--json` and the status is the
  exit code (`0→200`, `1→422`, `2→400`, `3→202`); a command that writes refuses `GET`; a missing or wrong
  token is `401`, a non-loopback host without a token and a cross-origin request are `403`, and `serve`
  refuses a non-loopback address without a token; a `POST` that declares any type but JSON is refused, body or
  no body; interrupting `serve` cancels the command that is running and tears its sandbox down; a panic is
  `500`, forwarded to the sink with its message screened; a nit sent from the command line and over HTTP is triaged or, for an owner, becomes a task Intent,
  and the inbox lists it; half an `inlet` block refuses to start.

**[M3-2] Trace capture and wall-clock timing.** Every lane records the trace and the timing of §2.7 in its
Capsule; `run --json` and each Bench lane report `timing` and `scope`. Tests (`TestM3_2_*`): with a scripted clock
the five phases are exact, sum to `total_ms`, and the budget and anomaly flag follow from the scope; on a trace at
its bound, `execute_ms` ends before the trace is fetched and `collect_ms` after the transcript is serialized and
every member written; a lane within budget is not an anomaly; the prompt, the harness's reported prompt, tool
calls (string and structured), decision, and artifact, the sealed artifacts with hashes, and one record per phase
are in the transcript in order; verifier records follow harness records, and none is lost whether the file was
appended to, left without a trailing newline, or rewritten; a verify-only lane records no prompt; malformed lines,
unknown kinds, oversized fields, and records past the bound are said; a later lane of a Bench, and an HTTP write
that waited its turn, are charged the wait as `queued_ms`; a secret in the trace file blocks the Capsule with
nothing stored, including one that JSON escapes, at any depth of a tool's structured output, whole or cut at the
field bound; and a lane the gate refused leaves nothing it said in the Bench report, HTML or JSON.

**[M3-3] Trace search.** The Ledger (schema 2) adds `traces(capsule, repo, intent, checkpoint, started_at,
ended_at, model, harness, runner, tags, verdicts, pass, timed, queued_ms, boot_ms, execute_ms, verify_ms,
collect_ms, total_ms, budget_ms, anomaly, dominant, files, lines, records, screened)` and an FTS5 table over trace
record text; a database of an older schema asks for `ledger rebuild`. `chimera trail search` and `chimera trail
show` per §2.7. Tests (`TestM3_3_*`): search by text, kind, repository, phase bound, and anomaly, alone and
combined, with the documented order and bounds; a Capsule sealed before timing existed is found by total and never
by phase; incremental `index` and `rebuild` give the same dump with traces in it; a secret in a Capsule already in
the store — in a trace record or a verdict, verbatim or behind JSON escapes, at any depth of structured tool output,
whole or cut at the field bound — is absent from the index, the dump, `ledger query`, every search answer, and
`trail show`, which hold the rule ID instead; a secret-shaped query, repository name, or address is not echoed back;
end to end, a slow run is found by `--slow-over` and `--anomalous`, and a fast one is not found by `--slow-over`.

---

## 8. Non-goals

- A hosted SaaS, accounts, or billing. Chimera is a binary plus your own object store. `chimera serve` is that
  binary behind a port, for the agents and scripts of whoever runs it.
- A scheduler. Chimera has no schedule primitive: cron, a CI trigger, or an agent calls `chimera run`, `chimera
  land run`, or their endpoints.
- An agent or model wrapper. Harnesses are external commands.
- Embedding or vector retrieval (until a Bench shows FTS5 missing; see Doctrine 5).
- Evidence storage in Git, and Git storage in the object store.
