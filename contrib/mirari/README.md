# Chimera ↔ Mirari Auto-Reconcile Bridge

`chimera-mirari-reconcile` connects a Mirari-managed Git repository to `chimera lane`. After a push or webhook
trigger, it reads Mirari's machine-readable promise status and diff, attaches optional living-gallery context,
and dispatches only the promises that actually need reconciliation—bounded by `--max-promises` so a single push
cannot fan out unbounded sandboxes.

It is optional operator tooling (Node.js 22+, standard library only, zero external dependencies). Nothing in the
`chimera` Go binary depends on it.

| File | Purpose |
| --- | --- |
| `chimera-mirari-reconcile.mjs` | Executable CLI and exported library (`parseWorklist`, `buildPromiseBrief`, `buildChimeraArgs`, `runMirariReconcile`). |
| `chimera-mirari-reconcile.test.mjs` | `node --test` unit and optional real-`mirari` integration suite. |

## How it works

In `--workdir` (default: current directory):

1. Runs `mirari status --json` (`mirari.status/v1`) and `mirari diff [<base>] --json` (`mirari.diff/v1`, where
   exit `0` means no changes and exit `1` means changes exist; exit `2` fails closed).
2. If `gallery/manifest.json` exists in `--workdir`, runs `mirari gallery --json` (`mirari.gallery-index/v1`)
   and attaches per-promise screen/story freshness and defect context to each brief.
3. Computes a deterministic, deduplicated worklist of promises needing reconciliation (`failing`, `stale`,
   `unproved`, or newly `changed` when not already `proved`), prioritized by severity and whether the promise
   was touched in `mirari diff`.
4. If the worklist is empty, exits `0` immediately with `{ ok: true, worklist_count: 0, dispatched: 0, results: [] }`
   so zero sandboxes are provisioned.
5. For up to `--max-promises` items, computes the canonical `folio:<sha256>` Intent ID and invokes:

```sh
chimera --config <config> --profile <profile> lane \
  --lane <lane> --intent folio:<sha256> --repo <owner/name> \
  --brief <reconcile-brief> --json
```

Each brief names the promise ID, file path, reason (`unproved`, `stale`, `failing`, or `changed`), gallery
freshness/screen context when present, and exact verification commands (`mirari record <id>` and
`mirari gallery check`).

The bridge fails closed (exit `1`) if `--workdir` is unusable, any `mirari` command fails or returns invalid
JSON, or any dispatched `chimera lane` exits non-zero or reports `pass !== true`.

## Configuration

Every value flag falls back to a `CHIMERA_MIRARI_*` environment variable; flags override env vars, and env vars
override defaults. Paths may start with `~/`.

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--workdir <dir>` | `CHIMERA_MIRARI_WORKDIR` | `process.cwd()` |
| `--base <rev>` | `CHIMERA_MIRARI_BASE` | unset (Mirari default merge base) |
| `--profile <name>` | `CHIMERA_MIRARI_PROFILE` | `default` |
| `--lane <name>` | `CHIMERA_MIRARI_LANE` | `default-builder` |
| `--repo <owner/name>` | `CHIMERA_MIRARI_REPO` | `acme/example` |
| `--config <path>` | `CHIMERA_MIRARI_CONFIG` | `~/.config/chimera/chimera.yaml` |
| `--mirari-bin <path>` | `CHIMERA_MIRARI_BIN` | `mirari` (from `PATH`) |
| `--chimera-bin <path>` | `CHIMERA_MIRARI_CHIMERA_BIN` | `chimera` (from `PATH`) |
| `--max-promises <n>` | `CHIMERA_MIRARI_MAX_PROMISES` | `5` |

Other flags:

- `--dry-run`: computes the worklist and exact `chimera lane` invocations without executing `chimera`.
- `--json`: prints one deterministic JSON summary `{ ok, workdir, worklist_count, dispatched, results }`.

Exit codes: `0` clean or all dispatches passed, `1` failure (fail closed), `2` usage error.

## Install and webhook usage

```sh
install -Dm0755 contrib/mirari/chimera-mirari-reconcile.mjs ~/.local/bin/chimera-mirari-reconcile
```

Dry-run preview against a local checkout:

```sh
chimera-mirari-reconcile \
  --workdir /path/to/checkout \
  --base HEAD~1 \
  --profile default \
  --lane default-builder \
  --repo acme/example \
  --dry-run --json
```

Post-push webhook handler example (after fetching and checking out the pushed commit):

```sh
CHIMERA_MIRARI_PROFILE=default \
CHIMERA_MIRARI_LANE=default-builder \
CHIMERA_MIRARI_REPO=acme/example \
CHIMERA_MIRARI_MAX_PROMISES=5 \
chimera-mirari-reconcile \
  --workdir /srv/checkouts/example \
  --base "$PUSH_BEFORE_SHA" \
  --json
```

Keep operator config (`~/.config/chimera/chimera.yaml`) and credential environment files outside any Git
repository with mode `0600`.

## Test

```sh
node --test contrib/mirari/chimera-mirari-reconcile.test.mjs
```

To also run end-to-end tests against a real `mirari` binary:

```sh
MIRARI_BIN=/path/to/mirari node --test contrib/mirari/chimera-mirari-reconcile.test.mjs
```
