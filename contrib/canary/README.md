# Antigravity (agy) loud canary

`chimera-agy-canary` runs one read-only `chimera lane` call against the Antigravity (`agy`) harness every six hours
and fails **loudly**: anything short of an unambiguous pass writes a failed status record, raises the configured
alerts, and exits `1`. It is optional operator tooling; nothing in the `chimera` binary depends on it.

| File | Purpose |
| --- | --- |
| `chimera-agy-canary.mjs` | The canary. Node.js 22+, standard library only. |
| `chimera-agy-canary.service` | systemd user `oneshot` unit that runs it. |
| `chimera-agy-canary.timer` | Fires the service at 00:15, 06:15, 12:15, 18:15 UTC; catches up missed runs. |
| `chimera-agy-canary.test.mjs` | `node --test` suite, including `systemd-analyze verify` of both units. |

## What it checks

It runs, from `--workdir` / `CHIMERA_CANARY_WORKDIR` (or the current directory when unset):

```sh
chimera --config <config> --profile <profile> lane --lane <lane> --intent folio \
  --repo <repo> --brief <brief> --json
```

`chimera lane` refuses to run outside a Git work tree, so the working directory **must** be a Git worktree (any
checkout of the repository the lane targets). A configured workdir that is missing or not a directory fails closed.

The run passes only if `chimera` exits `0` and its last JSON object has `pass: true`, a `capsule` matching
`sha256:<64 hex>`, no `error`, and (when present) `lane.harness == "agy"`. A spawn error, a non-zero exit, missing
or non-JSON output, or any other shape fails closed.

Every run atomically replaces the status file (parent directory `0700`, file `0600`):

```json
{"ts":"2026-01-01T00:15:00.000Z","ok":true,"capsule":"sha256:…","durationMs":41234,"error":null}
```

On failure, in addition:

- **Wake inbox** (`--inbox-file`): appends one JSONL record under an exclusive `flock` on `<inbox>.lock`, opened
  with `O_NOFOLLOW`, mode `0600`, and `fsync`ed with its directory. The record has a 64-hex `id`,
  `status: "pending"`, `priority: "high"`, `urgency: "immediate"`, `kind: "agy-canary-alert"`,
  `source: "chimera-agy-canary"`, `lane`, `capsule`, `error`, and `message`. The canary refuses to append to an
  inbox that is a symlink or holds a malformed record.
- **Board** (`--board-cli`): runs `node <board-cli> post <channel> --kind blocker --tags agy-canary,alert --body
  <message>` with a 15 s timeout.

Alert channels are independent: a broken inbox or an unreachable board never suppresses the other channel or the
exit code `1`. A status file that cannot be written (unwritable directory, path is a directory, …) is itself a
failure: the run records `statusWriteError`, marks `ok: false`, still raises every configured alert, still prints
the `--json` record (with `statusWriteError`) on stdout, and exits `1`.

## Configuration

Every value flag falls back to an environment variable; an explicit flag wins over the variable, the variable wins
over the default. Empty variables count as unset. Paths may start with `~/`.

| Flag | Variable | Default |
| --- | --- | --- |
| `--profile` | `CHIMERA_CANARY_PROFILE` | `default` |
| `--lane` | `CHIMERA_CANARY_LANE` | `gemini-canary` |
| `--repo` | `CHIMERA_CANARY_REPO` | `acme/example` |
| `--config` | `CHIMERA_CANARY_CONFIG` | `~/.config/chimera/chimera.yaml` |
| `--status-file` | `CHIMERA_CANARY_STATUS_FILE` | `~/.local/share/chimera/agy-canary.json` |
| `--inbox-file` | `CHIMERA_CANARY_INBOX_FILE` | unset: no wake-inbox alert |
| `--board-cli` | `CHIMERA_CANARY_BOARD_CLI` | unset: no board alert |
| `--board-channel` | `CHIMERA_CANARY_BOARD_CHANNEL` | `ops` |
| `--chimera-bin` | `CHIMERA_CANARY_BIN` | `chimera` (from `PATH`) |
| `--brief` | `CHIMERA_CANARY_BRIEF` | read-only `git rev-parse --short HEAD` brief |
| `--workdir` | `CHIMERA_CANARY_WORKDIR` | unset: the current directory; must be a Git worktree |

Other flags: `--json` prints the status record on stdout; `--dry-run` skips `chimera` and records a pass;
`--mock-fail [--mock-error MSG]` records a failure and fires every configured alert. Exit codes: `0` pass, `1`
fail, `2` usage error.

## Install

```sh
install -Dm0755 contrib/canary/chimera-agy-canary.mjs ~/.local/bin/chimera-agy-canary
install -Dm0644 -t ~/.config/systemd/user \
  contrib/canary/chimera-agy-canary.service contrib/canary/chimera-agy-canary.timer
```

The service reads two environment files:

- `~/.config/chimera/chimera.env` (**required**): the environment `chimera` itself needs to run the lane — the
  same values you export in an interactive shell. The service will not start without it.
- `~/.config/chimera/canary.env` (optional file, but it must set `CHIMERA_CANARY_WORKDIR`): host-specific
  `CHIMERA_CANARY_*` overrides, for example:

```sh
CHIMERA_CANARY_WORKDIR=/home/you/src/example   # required: a Git worktree; the unit's default cwd (~) is not one
CHIMERA_CANARY_PROFILE=default
CHIMERA_CANARY_REPO=acme/example
CHIMERA_CANARY_INBOX_FILE=/home/you/.local/share/chimera/wake-inbox.jsonl
# CHIMERA_CANARY_BOARD_CLI=/path/to/board/cli.mjs
# CHIMERA_CANARY_BOARD_CHANNEL=ops
```

The unit does not set `WorkingDirectory=`, so without `CHIMERA_CANARY_WORKDIR` the canary runs from the home
directory and every run fails with `run inside a git work tree`. Alternatively, set `WorkingDirectory=` to a Git
worktree in a drop-in (`systemctl --user edit chimera-agy-canary.service`).

Keep both files `0600`; they never belong in a repository. systemd does not expand `~` or `%h` inside environment
files, but the canary expands a leading `~/` itself.

## Self-test, then enable

```sh
chimera-agy-canary --dry-run --json                    # exit 0, writes the status file, no alerts
chimera-agy-canary --mock-fail --mock-error 'self-test' --json \
  --inbox-file /tmp/agy-canary-inbox.jsonl             # exit 1, one pending alert appended (+ board if set)

systemctl --user daemon-reload
systemctl --user start chimera-agy-canary.service      # one real run now
systemctl --user status chimera-agy-canary.service
cat ~/.local/share/chimera/agy-canary.json
systemctl --user enable --now chimera-agy-canary.timer
systemctl --user list-timers chimera-agy-canary.timer
```

A failed run leaves the unit in the `failed` state, so it also shows in `systemctl --user --failed`. To keep the
timer running while logged out, run `loginctl enable-linger "$USER"` once.

## Test

```sh
node --test contrib/canary/chimera-agy-canary.test.mjs
```

The unit checks run `systemd-analyze verify` in `--user` scope when a user manager is reachable and in system scope
otherwise (CI containers without D-Bus), and fail on any diagnostic. They skip only on hosts without
`systemd-analyze`.
