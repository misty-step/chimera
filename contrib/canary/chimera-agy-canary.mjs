#!/usr/bin/env node
// chimera-agy-canary: a loud, fail-closed canary for the Antigravity (agy) lane.
//
// Runs one read-only `chimera lane` call, writes an atomic status JSON record, and on
// any failure raises alerts (optional locked wake-inbox JSONL record, optional board
// post) and exits 1. Standard library only; see README.md in this directory.
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

export const CANARY_BRIEF =
  'Do NOT edit any files. Run git rev-parse --short HEAD and reply with the SHA and AGY_CANARY_OK.';
export const CAPSULE_PATTERN = /^sha256:[a-f0-9]{64}$/;
export const INBOX_ID_PATTERN = /^[a-f0-9]{64}$/;

export const DEFAULTS = Object.freeze({
  profile: 'default',
  lane: 'gemini-canary',
  repo: 'acme/example',
  boardChannel: 'ops',
  chimeraBin: 'chimera',
  brief: CANARY_BRIEF,
});

// CLI option name -> environment variable fallback.
export const ENV_VARS = Object.freeze({
  profile: 'CHIMERA_CANARY_PROFILE',
  lane: 'CHIMERA_CANARY_LANE',
  repo: 'CHIMERA_CANARY_REPO',
  config: 'CHIMERA_CANARY_CONFIG',
  statusFile: 'CHIMERA_CANARY_STATUS_FILE',
  inboxFile: 'CHIMERA_CANARY_INBOX_FILE',
  boardCli: 'CHIMERA_CANARY_BOARD_CLI',
  boardChannel: 'CHIMERA_CANARY_BOARD_CHANNEL',
  chimeraBin: 'CHIMERA_CANARY_BIN',
  brief: 'CHIMERA_CANARY_BRIEF',
  workdir: 'CHIMERA_CANARY_WORKDIR',
});

const CHIMERA_TIMEOUT_MS = 14 * 60 * 1000;
const BOARD_TIMEOUT_MS = 15 * 1000;
const FLOCK_CANDIDATES = ['/usr/bin/flock', '/bin/flock'];

export function defaultPaths(home = homedir()) {
  return {
    config: join(home, '.config/chimera/chimera.yaml'),
    statusFile: join(home, '.local/share/chimera/agy-canary.json'),
  };
}

function firstSet(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value !== '') return value;
  }
  return undefined;
}

function expandHome(value, home) {
  if (value === undefined) return undefined;
  if (value === '~') return home;
  return value.startsWith('~/') ? join(home, value.slice(2)) : value;
}

function resolvePath(value, home) {
  const expanded = expandHome(value, home);
  return expanded === undefined ? null : resolve(expanded);
}

// Precedence for every setting: explicit option (CLI flag) > CHIMERA_CANARY_* env > default.
// Empty strings count as unset so a blank line in an EnvironmentFile cannot erase a default.
export function resolveSettings(options = {}, env = process.env, home = homedir()) {
  const pick = (key) => firstSet(options[key], env[ENV_VARS[key]]);
  const defaults = defaultPaths(home);
  return {
    profile: pick('profile') ?? DEFAULTS.profile,
    lane: pick('lane') ?? DEFAULTS.lane,
    repo: pick('repo') ?? DEFAULTS.repo,
    brief: pick('brief') ?? DEFAULTS.brief,
    boardChannel: pick('boardChannel') ?? DEFAULTS.boardChannel,
    chimeraBin: expandHome(pick('chimeraBin'), home) ?? DEFAULTS.chimeraBin,
    config: resolvePath(pick('config') ?? defaults.config, home),
    statusFile: resolvePath(pick('statusFile') ?? defaults.statusFile, home),
    inboxFile: resolvePath(pick('inboxFile'), home),
    boardCli: resolvePath(pick('boardCli'), home),
    // `chimera lane` must run inside a Git work tree; unset means the current directory.
    workdir: resolvePath(pick('workdir'), home),
  };
}

export function buildChimeraArgs(configPath, { profile, lane, repo, brief } = {}) {
  return [
    '--config', configPath,
    '--profile', profile ?? DEFAULTS.profile,
    'lane',
    '--lane', lane ?? DEFAULTS.lane,
    '--intent', 'folio',
    '--repo', repo ?? DEFAULTS.repo,
    '--brief', brief ?? DEFAULTS.brief,
    '--json',
  ];
}

function sanitizeOneLine(value, maxLen = 320) {
  return String(value ?? '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function parseChimeraOutput(stdout) {
  const raw = String(stdout ?? '').trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    const lines = raw.split('\n').map((line) => line.trim()).filter((line) => line.startsWith('{'));
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      try {
        return JSON.parse(lines[i]);
      } catch {
        // keep searching backwards for the last complete JSON line
      }
    }
    return null;
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function extractCapsule(parsed) {
  if (!isPlainObject(parsed)) return null;
  const candidate = parsed.capsule ?? parsed.capsule_id ?? parsed.capsuleId ?? parsed.id ?? parsed.run_id ?? null;
  return typeof candidate === 'string' && candidate.trim() ? candidate.trim() : null;
}

// Every path that is not an unambiguous agy pass with a sha256 capsule fails closed.
export function evaluateChimeraResult(proc) {
  if (proc.error) {
    return {
      ok: false,
      capsule: null,
      error: sanitizeOneLine(`chimera spawn failed: ${proc.error.code || proc.error.message}`),
    };
  }
  const parsed = parseChimeraOutput(proc.stdout);
  const diagnosticCapsule = extractCapsule(parsed);
  if (proc.status !== 0) {
    const exit = proc.status ?? `signal ${proc.signal ?? 'unknown'}`;
    const detail = parsed?.error || parsed?.message || proc.stderr || proc.stdout || `exit code ${exit}`;
    return {
      ok: false,
      capsule: diagnosticCapsule,
      error: sanitizeOneLine(`chimera exited ${exit}: ${detail}`),
    };
  }
  if (!isPlainObject(parsed)) {
    return {
      ok: false,
      capsule: null,
      error: 'chimera exited 0 without valid JSON object output',
    };
  }
  const rawCapsule = typeof parsed.capsule === 'string' ? parsed.capsule : null;
  const validCapsule = rawCapsule && CAPSULE_PATTERN.test(rawCapsule) ? rawCapsule : null;
  if (parsed.pass !== true) {
    const passState = parsed.pass === undefined ? 'missing' : JSON.stringify(parsed.pass);
    const detail = parsed.error || parsed.message || `pass=${passState}`;
    return {
      ok: false,
      capsule: validCapsule ?? diagnosticCapsule,
      error: sanitizeOneLine(`chimera canary failed (pass !== true): ${detail}`),
    };
  }
  if (!validCapsule) {
    return {
      ok: false,
      capsule: null,
      error: sanitizeOneLine(
        `chimera canary missing valid sha256 capsule (got ${rawCapsule === null ? 'missing/null' : rawCapsule})`,
      ),
    };
  }
  const laneHarness = parsed.lane?.harness;
  if (laneHarness !== undefined && laneHarness !== null && laneHarness !== 'agy') {
    return {
      ok: false,
      capsule: validCapsule,
      error: sanitizeOneLine(`chimera canary unexpected lane.harness: ${laneHarness}`),
    };
  }
  if (parsed.error) {
    return {
      ok: false,
      capsule: validCapsule,
      error: sanitizeOneLine(`chimera canary reported error: ${parsed.error}`),
    };
  }
  return { ok: true, capsule: validCapsule, error: null };
}

// A configured workdir that is missing or not a directory fails closed with a clear
// error instead of an ambiguous spawn ENOENT.
function checkWorkdir(workdir) {
  if (!workdir) return null;
  try {
    if (statSync(workdir).isDirectory()) return null;
    return 'chimera workdir is not a directory';
  } catch (error) {
    return sanitizeOneLine(`chimera workdir unusable: ${error.code || error.message}`);
  }
}

function writeStatusAtomic(statusFile, record) {
  mkdirSync(dirname(statusFile), { recursive: true, mode: 0o700 });
  const temp = `${statusFile}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temp, `${JSON.stringify(record, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
    renameSync(temp, statusFile);
  } finally {
    rmSync(temp, { force: true });
  }
}

// Holds an exclusive flock(1) on `${path}.lock` for the duration of work(). The child
// locks the inherited open file description, which this process keeps until close.
function withLock(path, work) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const flock = FLOCK_CANDIDATES.find((candidate) => existsSync(candidate));
  if (!flock) throw new Error('wake lock unavailable: flock(1) not found');
  const fd = openSync(`${path}.lock`, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  try {
    fchmodSync(fd, 0o600);
    const result = spawnSync(flock, ['-w', '4', '3'], {
      stdio: ['ignore', 'ignore', 'ignore', fd],
      timeout: 4500,
      killSignal: 'SIGKILL',
    });
    if (result.status !== 0) throw new Error('wake lock unavailable');
    return work();
  } finally {
    closeSync(fd);
  }
}

// Refuses to append to a log that is not a well-formed pending/acked JSONL inbox, so a
// reader of the inbox never sees records it would reject.
function validateInboxLog(log) {
  if (log && !log.endsWith('\n')) throw new Error('incomplete inbox record');
  const state = new Map();
  for (const line of log.split('\n').slice(0, -1)) {
    const record = JSON.parse(line);
    if (!INBOX_ID_PATTERN.test(record.id ?? '')) throw new Error('invalid inbox ID');
    const current = state.get(record.id);
    if (record.status === 'pending' && !current) state.set(record.id, 'pending');
    else if (record.status === 'acked' && current === 'pending') state.set(record.id, 'acked');
    else throw new Error('invalid inbox transition');
  }
}

function appendInboxRecord(path, record) {
  withLock(path, () => {
    let fd;
    try {
      try {
        fd = openSync(path, constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDWR | constants.O_APPEND);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      if (fd !== undefined) {
        if (!fstatSync(fd).isFile()) throw new Error('invalid inbox file');
        validateInboxLog(readFileSync(fd, 'utf8'));
      } else {
        fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW, 0o600);
      }
      fchmodSync(fd, 0o600);
      writeFileSync(fd, `${JSON.stringify(record)}\n`);
      fsyncSync(fd);
      const dir = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY);
      try {
        fsyncSync(dir);
      } finally {
        closeSync(dir);
      }
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  });
}

export function alertMessage(lane, record) {
  return (
    `[ALERT][HIGH] Chimera agy canary FAILED (${lane}): ${record.error}` +
    (record.capsule ? ` (capsule: ${record.capsule})` : '')
  );
}

function appendWakeAlert(inboxFile, lane, record) {
  const id = createHash('sha256').update(`agy-canary-fail:${record.ts}:${randomUUID()}`).digest('hex');
  const entry = {
    id,
    ts: record.ts,
    status: 'pending',
    priority: 'high',
    urgency: 'immediate',
    kind: 'agy-canary-alert',
    source: 'chimera-agy-canary',
    lane,
    capsule: record.capsule,
    error: record.error,
    message: alertMessage(lane, record),
  };
  appendInboxRecord(inboxFile, entry);
  return entry;
}

function postBoardAlert(boardCli, channel, message, env) {
  const result = spawnSync(
    process.execPath,
    [boardCli, 'post', channel, '--kind', 'blocker', '--tags', 'agy-canary,alert', '--body', message],
    { encoding: 'utf8', timeout: BOARD_TIMEOUT_MS, killSignal: 'SIGKILL', env },
  );
  let error = null;
  if (result.error) error = sanitizeOneLine(result.error.code || result.error.message);
  else if (result.status !== 0) error = sanitizeOneLine(result.stderr || `exit ${result.status ?? result.signal}`);
  return { attempted: true, ok: error === null, status: result.status, error };
}

export function runCanary(options = {}) {
  const env = options.env ?? process.env;
  const settings = resolveSettings(options, env, options.home ?? homedir());
  const dryRun = Boolean(options.dryRun);
  const mockFail = Boolean(options.mockFail);
  const mockError = options.mockError
    ? sanitizeOneLine(options.mockError)
    : 'simulated agy canary failure (--mock-fail)';

  const startedAt = Date.now();
  const ts = new Date(startedAt).toISOString();
  let outcome;
  if (mockFail) {
    outcome = { ok: false, capsule: options.mockCapsule ?? null, error: mockError };
  } else if (dryRun) {
    outcome = { ok: true, capsule: 'dry-run', error: null };
  } else {
    const workdirError = checkWorkdir(settings.workdir);
    if (workdirError) {
      outcome = { ok: false, capsule: null, error: workdirError };
    } else {
      const proc = spawnSync(settings.chimeraBin, buildChimeraArgs(settings.config, settings), {
        encoding: 'utf8',
        timeout: options.timeoutMs ?? CHIMERA_TIMEOUT_MS,
        killSignal: 'SIGKILL',
        env,
        ...(settings.workdir ? { cwd: settings.workdir } : {}),
      });
      outcome = evaluateChimeraResult(proc);
    }
  }

  const status = {
    ts,
    ok: outcome.ok,
    capsule: outcome.capsule,
    durationMs: Math.max(0, Date.now() - startedAt),
    error: outcome.error,
  };
  // A status record that cannot be persisted is itself a failure: record why, then keep
  // going so the alerts, the JSON output, and exit 1 still happen.
  let statusWriteError = null;
  try {
    writeStatusAtomic(settings.statusFile, status);
  } catch (error) {
    statusWriteError = sanitizeOneLine(`status file write failed: ${error.code || error.message}`);
    status.ok = false;
    status.error = status.error ? sanitizeOneLine(`${status.error}; ${statusWriteError}`) : statusWriteError;
  }

  let wakeAlert = null;
  let wakeAlertError = null;
  let boardAlert = null;
  if (!status.ok) {
    // Each alert channel is independent: one failing never suppresses the other or the exit code.
    if (settings.inboxFile) {
      try {
        wakeAlert = appendWakeAlert(settings.inboxFile, settings.lane, status);
      } catch (error) {
        wakeAlertError = sanitizeOneLine(error.code || error.message);
      }
    }
    if (settings.boardCli) {
      boardAlert = postBoardAlert(settings.boardCli, settings.boardChannel, alertMessage(settings.lane, status), env);
    }
  }

  return {
    status,
    settings,
    statusFile: settings.statusFile,
    statusWriteError,
    inboxFile: settings.inboxFile,
    wakeAlert,
    wakeAlertError,
    boardAlert,
  };
}

const USAGE = `usage: chimera-agy-canary [--json] [--dry-run] [--mock-fail [--mock-error MSG]]
  [--profile NAME] [--lane NAME] [--repo OWNER/NAME] [--config PATH] [--chimera-bin PATH]
  [--brief TEXT] [--workdir PATH] [--status-file PATH] [--inbox-file PATH] [--board-cli PATH]
  [--board-channel NAME]
Every value flag falls back to a CHIMERA_CANARY_* environment variable; see README.md.
`;

export function main(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env } = {}) {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        help: { type: 'boolean', short: 'h', default: false },
        'dry-run': { type: 'boolean', default: false },
        'mock-fail': { type: 'boolean', default: false },
        'mock-error': { type: 'string' },
        json: { type: 'boolean', default: false },
        profile: { type: 'string' },
        lane: { type: 'string' },
        repo: { type: 'string' },
        config: { type: 'string' },
        'status-file': { type: 'string' },
        'inbox-file': { type: 'string' },
        'board-cli': { type: 'string' },
        'board-channel': { type: 'string' },
        'chimera-bin': { type: 'string' },
        brief: { type: 'string' },
        workdir: { type: 'string' },
      },
    }));
  } catch (err) {
    stderr.write(`chimera-agy-canary: ${err.message}\n${USAGE}`);
    return 2;
  }
  if (values.help) {
    stdout.write(USAGE);
    return 0;
  }

  const result = runCanary({
    env,
    dryRun: values['dry-run'],
    mockFail: values['mock-fail'],
    mockError: values['mock-error'],
    profile: values.profile,
    lane: values.lane,
    repo: values.repo,
    config: values.config,
    statusFile: values['status-file'],
    inboxFile: values['inbox-file'],
    boardCli: values['board-cli'],
    boardChannel: values['board-channel'],
    chimeraBin: values['chimera-bin'],
    brief: values.brief,
    workdir: values.workdir,
  });

  if (result.statusWriteError) stderr.write(`chimera-agy-canary: ${result.statusWriteError}\n`);
  if (result.wakeAlertError) stderr.write(`chimera-agy-canary: wake-inbox alert failed: ${result.wakeAlertError}\n`);
  if (result.boardAlert && !result.boardAlert.ok) {
    stderr.write(`chimera-agy-canary: board alert failed: ${result.boardAlert.error}\n`);
  }
  if (values.json) {
    const record = result.statusWriteError
      ? { ...result.status, statusWriteError: result.statusWriteError }
      : result.status;
    stdout.write(`${JSON.stringify(record)}\n`);
  } else if (result.status.ok) {
    stdout.write(`AGY_CANARY_OK capsule=${result.status.capsule ?? 'none'} durationMs=${result.status.durationMs}\n`);
  } else {
    stderr.write(`AGY_CANARY_FAIL error=${result.status.error}\n`);
  }
  return result.status.ok ? 0 : 1;
}

// Run as a CLI whether invoked by path, through a symlink, or from an installed copy.
function invokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  process.exitCode = main(process.argv.slice(2));
}
