#!/usr/bin/env node
// chimera-reflect: the daily reflection loop.
//
// Mines an agent session archive (SQLite + FTS5), the Chimera Ledger or trace
// metadata, friction.jsonl complaints, and harness-ledger.jsonl experiments for one
// time window; synthesizes deterministic Lessons and Upgrade Proposals; writes durable
// daily artifacts; idempotently queues actionable proposals; and, only when asked,
// dispatches a bounded command per new proposal. Node.js 22+ standard library only
// (node:sqlite, with a sqlite3(1) CLI fallback). See README.md in this directory.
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
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

export const SCHEMA = 'chimera.reflect/v1';
export const PROPOSALS_SCHEMA = 'chimera.reflect.proposals/v1';
export const QUEUE_SCHEMA = 'chimera.reflect.proposal/v1';
export const DISPATCH_SCHEMA = 'chimera.reflect.dispatch/v1';
export const PROPOSAL_ID_PATTERN = /^[a-f0-9]{16}$/;
export const CATEGORIES = Object.freeze(['harness', 'skill', 'workflow', 'check']);
export const SEVERITIES = Object.freeze(['p1', 'p2', 'p3']);
// Proposals at these severities are actionable: queued and (with --dispatch) dispatched.
export const ACTIONABLE = Object.freeze(['p1', 'p2']);

export const DEFAULTS = Object.freeze({
  windowHours: 24,
  outDir: './reflections',
  maxProposals: 5,
  ftsQueries: 'error,fail,timeout,retry,fallback,blocked,leak,regression,friction',
  chimeraBin: 'chimera',
  sqliteDriver: 'auto',
  dispatchTimeoutSec: 300,
});

// CLI option name -> environment variable fallback.
export const ENV_VARS = Object.freeze({
  date: 'CHIMERA_REFLECT_DATE',
  windowHours: 'CHIMERA_REFLECT_WINDOW_HOURS',
  sessionDb: 'CHIMERA_REFLECT_SESSION_DB',
  chimeraLedger: 'CHIMERA_REFLECT_CHIMERA_LEDGER',
  chimeraBin: 'CHIMERA_REFLECT_CHIMERA_BIN',
  profile: 'CHIMERA_REFLECT_PROFILE',
  config: 'CHIMERA_REFLECT_CONFIG',
  friction: 'CHIMERA_REFLECT_FRICTION',
  harnessLedger: 'CHIMERA_REFLECT_HARNESS_LEDGER',
  outDir: 'CHIMERA_REFLECT_OUT_DIR',
  queueFile: 'CHIMERA_REFLECT_QUEUE_FILE',
  dispatchCmd: 'CHIMERA_REFLECT_DISPATCH_CMD',
  dispatch: 'CHIMERA_REFLECT_DISPATCH',
  dispatchTimeoutSec: 'CHIMERA_REFLECT_DISPATCH_TIMEOUT_SEC',
  maxProposals: 'CHIMERA_REFLECT_MAX_PROPOSALS',
  ftsQueries: 'CHIMERA_REFLECT_FTS_QUERIES',
  sqliteDriver: 'CHIMERA_REFLECT_SQLITE_DRIVER',
  dryRun: 'CHIMERA_REFLECT_DRY_RUN',
});

const DAY_MS = 24 * 60 * 60 * 1000;
const CHIMERA_TIMEOUT_MS = 2 * 60 * 1000;
const SQLITE_CLI_TIMEOUT_MS = 60 * 1000;
const MAX_FTS_TERMS = 32;
const MAX_FTS_TERM_LEN = 64;
const SAMPLE_LIMIT = 3;
const FLOCK_CANDIDATES = ['/usr/bin/flock', '/bin/flock'];
const SQLITE_HEADER = 'SQLite format 3\u0000';

// Session status/verdict values that count as a failure (compared lower-cased).
export const FAILING_STATES = Object.freeze([
  'fail', 'failed', 'failure', 'error', 'errored', 'timeout', 'timed_out', 'timedout',
  'blocked', 'aborted', 'crashed', 'rejected', 'red',
]);
const PASSING_STATES = new Set(['pass', 'passed', 'ok', 'success', 'succeeded', 'green', 'true', '1']);
const CLOSED_QUEUE_STATES = new Set(['done', 'closed', 'resolved']);

export class UsageError extends Error {}

// ---------------------------------------------------------------------------
// Small helpers

function firstSet(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && String(value) !== '') return value;
  }
  return undefined;
}

function expandHome(value, home) {
  if (value === undefined || value === null) return undefined;
  const text = String(value);
  if (text === '~') return home;
  return text.startsWith('~/') ? join(home, text.slice(2)) : text;
}

function resolvePath(value, home, cwd) {
  const expanded = expandHome(value, home);
  return expanded === undefined ? null : resolve(cwd, expanded);
}

function parseBool(raw) {
  if (raw === undefined || raw === null || raw === '') return false;
  if (typeof raw === 'boolean') return raw;
  return /^(1|true|yes|on)$/i.test(String(raw).trim());
}

function parsePositiveInt(raw, name, fallback, max) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const text = String(raw).trim();
  if (!/^[1-9]\d*$/.test(text)) throw new UsageError(`--${name} must be a positive integer (got ${JSON.stringify(text)})`);
  const value = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(value) || value > max) throw new UsageError(`--${name} must be at most ${max} (got ${text})`);
  return value;
}

export function todayUtc(now = Date.now()) {
  return new Date(now).toISOString().slice(0, 10);
}

function parseDate(raw) {
  const text = String(raw).trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (!match) throw new UsageError(`--date must be YYYY-MM-DD (got ${JSON.stringify(text)})`);
  const ms = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (new Date(ms).toISOString().slice(0, 10) !== text) throw new UsageError(`--date is not a calendar date (got ${text})`);
  return { date: text, startMs: ms };
}

function sha256Hex(text) {
  return createHash('sha256').update(text).digest('hex');
}

// Stable proposal identity: the first 16 hex of sha256("<category>\n<title>"). Titles never
// carry counts or dates, so the same problem keeps the same ID from one day to the next.
export function proposalId(category, title) {
  return sha256Hex(`${category}\n${title}`).slice(0, 16);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Masks secrets and personal identifiers before any text leaves the miner. Applied to
// every free-text field that reaches an artifact, stdout, the queue, or a dispatch.
const REDACTIONS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[redacted-private-key]'],
  [/\b(sk|rk|pk)-[A-Za-z0-9_-]{16,}/g, '[redacted-token]'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/g, '[redacted-token]'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, '[redacted-token]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, '[redacted-token]'],
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '[redacted-token]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g, '[redacted-jwt]'],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [redacted]'],
  [/\b(api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|pwd)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1$2[redacted]'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[redacted-email]'],
  [/\/(home|Users)\/[^/\s]+/g, '~'],
];

export function redact(text) {
  let out = String(text ?? '');
  for (const [pattern, replacement] of REDACTIONS) out = out.replace(pattern, replacement);
  return out;
}

function oneLine(value, maxLen = 240) {
  const text = String(value ?? '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

// Redacted, single-line, bounded text: the only form free text takes in any output.
export function clean(value, maxLen = 240) {
  return oneLine(redact(String(value ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ')), maxLen);
}

function toMs(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'number' || typeof value === 'bigint') {
    const n = Number(value);
    if (!Number.isFinite(n)) return null;
    return n >= 1e11 ? n : n * 1000;
  }
  const text = String(value).trim();
  if (/^\d+(\.\d+)?$/.test(text)) return toMs(Number(text));
  const ms = Date.parse(text);
  return Number.isNaN(ms) ? null : ms;
}

function isoMs(ms) {
  return ms === null || ms === undefined ? null : new Date(ms).toISOString();
}

function round(value, digits = 3) {
  if (value === null || value === undefined || !Number.isFinite(value)) return null;
  const f = 10 ** digits;
  return Math.round(value * f) / f;
}

function byCountThenKey(a, b) {
  return b.count - a.count || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
}

function readLines(path) {
  return readFileSync(path, 'utf8').split('\n').filter((line) => line.trim() !== '');
}

function sourceMissing(path) {
  try {
    return !statSync(path).isFile();
  } catch {
    return true;
  }
}

function hasSqliteHeader(path) {
  let fd;
  try {
    fd = openSync(path, 'r');
    const buf = Buffer.alloc(16);
    const n = readSync(fd, buf, 0, 16, 0);
    return n === 16 && buf.toString('latin1') === SQLITE_HEADER;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

// ---------------------------------------------------------------------------
// Settings

// Precedence for every setting: explicit option (CLI flag) > CHIMERA_REFLECT_* env > default.
// Empty strings count as unset so a blank line in an EnvironmentFile cannot erase a default.
export function resolveSettings(options = {}, env = process.env, home = homedir(), cwd = process.cwd(), now = Date.now()) {
  const pick = (key) => firstSet(options[key], env[ENV_VARS[key]]);
  const { date, startMs } = parseDate(pick('date') ?? todayUtc(now));
  const windowHours = parsePositiveInt(pick('windowHours'), 'window-hours', DEFAULTS.windowHours, 24 * 366);
  // The window ends at the close of --date, or now if that is earlier (a run for today
  // covers the trailing window up to the moment it runs). A past date is fully deterministic.
  const endMs = Math.min(startMs + DAY_MS, now);
  const window = {
    start: isoMs(endMs - windowHours * 60 * 60 * 1000),
    end: isoMs(endMs),
    hours: windowHours,
    startMs: endMs - windowHours * 60 * 60 * 1000,
    endMs,
  };
  const ftsRaw = String(pick('ftsQueries') ?? DEFAULTS.ftsQueries);
  const ftsQueries = [];
  for (const part of ftsRaw.split(',')) {
    const term = part.trim().slice(0, MAX_FTS_TERM_LEN);
    if (term && !ftsQueries.includes(term)) ftsQueries.push(term);
  }
  if (ftsQueries.length > MAX_FTS_TERMS) throw new UsageError(`--fts-queries accepts at most ${MAX_FTS_TERMS} terms`);
  const driver = String(pick('sqliteDriver') ?? DEFAULTS.sqliteDriver);
  if (!['auto', 'node', 'cli'].includes(driver)) throw new UsageError(`--sqlite-driver must be auto, node, or cli (got ${JSON.stringify(driver)})`);
  const friction = pick('friction');
  const settings = {
    date,
    window,
    sessionDb: resolvePath(pick('sessionDb'), home, cwd),
    chimeraLedger: resolvePath(pick('chimeraLedger'), home, cwd),
    chimeraBin: expandHome(pick('chimeraBin'), home) ?? DEFAULTS.chimeraBin,
    profile: pick('profile') === undefined ? null : String(pick('profile')),
    config: resolvePath(pick('config'), home, cwd),
    friction: friction === undefined
      ? []
      : String(friction).split(',').map((p) => p.trim()).filter(Boolean).map((p) => resolvePath(p, home, cwd)),
    harnessLedger: resolvePath(pick('harnessLedger'), home, cwd),
    outDir: resolvePath(pick('outDir') ?? DEFAULTS.outDir, home, cwd),
    queueFile: resolvePath(pick('queueFile'), home, cwd),
    dispatchCmd: pick('dispatchCmd') === undefined ? null : String(pick('dispatchCmd')),
    dispatch: parseBool(pick('dispatch')),
    dispatchTimeoutSec: parsePositiveInt(pick('dispatchTimeoutSec'), 'dispatch-timeout-sec', DEFAULTS.dispatchTimeoutSec, 3600),
    maxProposals: parsePositiveInt(pick('maxProposals'), 'max-proposals', DEFAULTS.maxProposals, 50),
    ftsQueries,
    sqliteDriver: driver,
    dryRun: parseBool(pick('dryRun')),
  };
  if (settings.dispatch && !settings.dispatchCmd) throw new UsageError('--dispatch requires --dispatch-cmd');
  if (settings.profile !== null && settings.profile.startsWith('-')) throw new UsageError('--profile must be a name, not a flag');
  return settings;
}

// ---------------------------------------------------------------------------
// SQLite access: node:sqlite when the runtime has it, sqlite3(1) otherwise. Read-only.

let nodeSqlite;
function loadNodeSqlite() {
  if (nodeSqlite !== undefined) return nodeSqlite;
  try {
    nodeSqlite = createRequire(import.meta.url)('node:sqlite');
  } catch {
    nodeSqlite = null;
  }
  return nodeSqlite;
}

function sqlite3Available() {
  const probe = spawnSync('sqlite3', ['-version'], { encoding: 'utf8', timeout: 5000 });
  return !probe.error && probe.status === 0;
}

function sqlLiteral(value) {
  if (value === null || value === undefined) return 'NULL';
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite SQL parameter');
    return Number.isInteger(value) ? value.toFixed(0) : String(value);
  }
  return `'${String(value).replace(/\u0000/g, '').replace(/'/g, "''")}'`;
}

// Binds parameters as SQL literals for the CLI driver. The statements are fixed in this
// file and contain no '?' outside placeholders; every value is quoted, never spliced raw.
function inlineParams(sql, params) {
  const parts = sql.split('?');
  if (parts.length - 1 !== params.length) throw new Error('SQL parameter count mismatch');
  let out = parts[0];
  for (let i = 0; i < params.length; i += 1) out += sqlLiteral(params[i]) + parts[i + 1];
  return out;
}

export function openSqlite(path, driver = 'auto') {
  let use = driver;
  if (use === 'auto') use = loadNodeSqlite() ? 'node' : sqlite3Available() ? 'cli' : null;
  if (use === null) throw new Error('no SQLite driver: need Node.js with node:sqlite or the sqlite3 CLI');
  if (use === 'node') {
    const mod = loadNodeSqlite();
    if (!mod) throw new Error('node:sqlite is unavailable in this Node.js runtime');
    const db = new mod.DatabaseSync(path, { readOnly: true });
    return {
      driver: 'node',
      all(sql, params = []) {
        return db.prepare(sql).all(...params).map((row) => ({ ...row }));
      },
      close() {
        db.close();
      },
    };
  }
  if (!sqlite3Available()) throw new Error('sqlite3 CLI not found');
  const abs = resolve(path);
  return {
    driver: 'cli',
    all(sql, params = []) {
      const proc = spawnSync('sqlite3', ['-readonly', '-bail', '-batch', '-json', abs, inlineParams(sql, params)], {
        encoding: 'utf8',
        timeout: SQLITE_CLI_TIMEOUT_MS,
        killSignal: 'SIGKILL',
        maxBuffer: 256 * 1024 * 1024,
      });
      if (proc.error) throw proc.error;
      if (proc.status !== 0) throw new Error(oneLine(proc.stderr || `sqlite3 exited ${proc.status}`));
      const out = proc.stdout.trim();
      return out ? JSON.parse(out) : [];
    },
    close() {},
  };
}

function tableSet(db) {
  return new Set(db.all("SELECT name FROM sqlite_master WHERE type IN ('table','view')").map((r) => r.name));
}

// Milliseconds since the epoch for a column holding ISO-8601 text, epoch seconds, or epoch ms.
function tsMsSql(col) {
  return `(CASE WHEN typeof(${col}) IN ('integer','real') THEN `
    + `(CASE WHEN ${col} >= 100000000000 THEN CAST(${col} AS INTEGER) ELSE CAST(${col} * 1000 AS INTEGER) END) `
    + `WHEN typeof(${col}) = 'text' THEN CAST(strftime('%s', ${col}) AS INTEGER) * 1000 ELSE NULL END)`;
}

// ---------------------------------------------------------------------------
// FTS5

// Turns one user-supplied term into a safe FTS5 expression: a single quoted phrase (all
// FTS5 operators, column filters, and parentheses lose their meaning inside quotes) with a
// trailing prefix '*' so "fail" also matches failed/failure/failing. The expression is bound
// as a parameter, never spliced into SQL. Returns null for a term with nothing searchable.
export function ftsPhrase(term) {
  const text = String(term ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!/[\p{L}\p{N}]/u.test(text)) return null;
  const quoted = `"${text.replace(/"/g, '""')}"`;
  return /[\p{L}\p{N}]$/u.test(text) && text.length >= 3 ? `${quoted}*` : quoted;
}

// ---------------------------------------------------------------------------
// Session archive

const SESSION_GROUPS = Object.freeze({ by_status: 'status', by_verdict: 'verdict', by_model: 'model', by_repo: 'repo' });

function failCondition(alias = 's') {
  const list = FAILING_STATES.map(() => '?').join(',');
  return {
    sql: `(lower(trim(CAST(${alias}.status AS TEXT))) IN (${list}) OR lower(trim(CAST(${alias}.verdict AS TEXT))) IN (${list}))`,
    params: [...FAILING_STATES, ...FAILING_STATES],
  };
}

function quantile(sorted, q) {
  if (!sorted.length) return null;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[idx];
}

function sessionRow(r) {
  return {
    id: clean(r.id, 80),
    title: clean(r.title, 160),
    repo: clean(r.repo, 120),
    model: clean(r.model, 80),
    status: clean(r.status, 40),
    verdict: clean(r.verdict, 40),
    started_at: isoMs(toMs(r.started_at)),
    duration_ms: r.duration_ms === null || r.duration_ms === undefined ? null : Number(r.duration_ms),
  };
}

function sessionMetrics(db, tables, where, params) {
  const metrics = { total: 0, by_status: [], by_verdict: [], by_model: [], by_repo: [], failing: 0, failure_rate: null };
  if (!tables.has('sessions')) return metrics;
  const w = where ? `WHERE ${where}` : '';
  metrics.total = Number(db.all(`SELECT count(*) AS n FROM sessions s ${w}`, params)[0].n);
  for (const [field, col] of Object.entries(SESSION_GROUPS)) {
    metrics[field] = db
      .all(
        `SELECT COALESCE(NULLIF(lower(trim(CAST(s.${col} AS TEXT))), ''), '(none)') AS k, count(*) AS n `
          + `FROM sessions s ${w} GROUP BY k ORDER BY n DESC, k ASC LIMIT 20`,
        params,
      )
      .map((r) => ({ key: clean(r.k, 120), count: Number(r.n) }));
  }
  const fail = failCondition();
  const failWhere = where ? `WHERE ${where} AND ${fail.sql}` : `WHERE ${fail.sql}`;
  metrics.failing = Number(db.all(`SELECT count(*) AS n FROM sessions s ${failWhere}`, [...params, ...fail.params])[0].n);
  metrics.failure_rate = metrics.total ? round(metrics.failing / metrics.total) : null;
  metrics.model_failures = db
    .all(
      `SELECT COALESCE(NULLIF(lower(trim(CAST(s.model AS TEXT))), ''), '(none)') AS k, count(*) AS n, `
        + `sum(CASE WHEN ${fail.sql} THEN 1 ELSE 0 END) AS f FROM sessions s ${w} GROUP BY k ORDER BY n DESC, k ASC LIMIT 20`,
      [...fail.params, ...params],
    )
    .map((r) => ({ key: clean(r.k, 120), count: Number(r.n), failing: Number(r.f), failure_rate: round(Number(r.f) / Number(r.n)) }));
  metrics.failing_sessions = db
    .all(
      `SELECT s.id, s.title, s.repo, s.model, s.status, s.verdict, s.started_at, s.duration_ms FROM sessions s ${failWhere} `
        + `ORDER BY ${tsMsSql('s.started_at')} DESC, CAST(s.id AS TEXT) ASC LIMIT 10`,
      [...params, ...fail.params],
    )
    .map(sessionRow);
  const durWhere = where ? `WHERE ${where} AND s.duration_ms IS NOT NULL` : 'WHERE s.duration_ms IS NOT NULL';
  const durations = db
    .all(`SELECT CAST(s.duration_ms AS INTEGER) AS d FROM sessions s ${durWhere} ORDER BY d ASC`, params)
    .map((r) => Number(r.d));
  metrics.duration = {
    count: durations.length,
    median_ms: quantile(durations, 0.5),
    p90_ms: quantile(durations, 0.9),
    max_ms: durations.length ? durations[durations.length - 1] : null,
  };
  metrics.slow_sessions = db
    .all(
      `SELECT s.id, s.title, s.repo, s.model, s.status, s.verdict, s.started_at, s.duration_ms FROM sessions s ${durWhere} `
        + 'ORDER BY CAST(s.duration_ms AS INTEGER) DESC, CAST(s.id AS TEXT) ASC LIMIT 5',
      params,
    )
    .map(sessionRow);
  return metrics;
}

function ftsHits(db, tables, terms, where, params, warnings) {
  if (!tables.has('entries_fts') || !tables.has('entries')) return [];
  const hits = [];
  const w = where ? ` AND ${where}` : '';
  for (const term of terms) {
    const expr = ftsPhrase(term);
    if (!expr) {
      warnings.push(`fts term ${JSON.stringify(clean(term, 64))} has nothing searchable; skipped`);
      continue;
    }
    try {
      const base = `FROM entries_fts JOIN entries e ON e.rowid = entries_fts.rowid WHERE entries_fts MATCH ?${w}`;
      const agg = db.all(`SELECT count(*) AS n, count(DISTINCT e.session_id) AS s ${base}`, [expr, ...params])[0];
      const samples = Number(agg.n)
        ? db
          .all(
            `SELECT e.session_id AS session_id, e.id AS entry_id, e.kind AS kind, e.ts AS ts, `
              + `snippet(entries_fts, -1, '[', ']', '…', 12) AS snip ${base} `
              + `ORDER BY ${tsMsSql('e.ts')} DESC, e.rowid ASC LIMIT ${SAMPLE_LIMIT}`,
            [expr, ...params],
          )
          .map((r) => ({
            session_id: clean(r.session_id, 80),
            entry_id: clean(r.entry_id, 80),
            kind: clean(r.kind, 40),
            ts: isoMs(toMs(r.ts)),
            snippet: clean(r.snip, 200),
          }))
        : [];
      hits.push({ term: clean(term, MAX_FTS_TERM_LEN), query: expr, hits: Number(agg.n), sessions: Number(agg.s), samples });
    } catch (error) {
      warnings.push(`fts term ${JSON.stringify(clean(term, 64))} failed: ${clean(error.message, 160)}`);
    }
  }
  return hits.sort((a, b) => b.hits - a.hits || b.sessions - a.sessions || (a.term < b.term ? -1 : a.term > b.term ? 1 : 0));
}

// Mines the session archive for the window. With no rows in the window, it summarises the
// whole archive instead (scope "all-time-fallback") so a fresh install still says something.
export function mineSessionArchive(path, { window, ftsQueries = DEFAULTS.ftsQueries.split(','), driver = 'auto' } = {}) {
  const result = { source: 'session-db', path, available: false, scope: null, warnings: [], metrics: null, fts_hits: [] };
  if (!path) {
    result.warnings.push('not configured; skipped');
    return result;
  }
  if (sourceMissing(path)) {
    result.warnings.push('not found; skipped');
    return result;
  }
  if (!hasSqliteHeader(path)) {
    result.warnings.push('is not a SQLite database; skipped');
    return result;
  }
  let db;
  try {
    db = openSqlite(path, driver);
    result.driver = db.driver;
    const tables = tableSet(db);
    for (const t of ['sessions', 'entries', 'entries_fts']) {
      if (!tables.has(t)) result.warnings.push(`has no ${t} table; its signals are skipped`);
    }
    if (!tables.has('sessions') && !tables.has('entries')) return result;
    const sWhere = `${tsMsSql('COALESCE(s.started_at, s.ended_at)')} >= ? AND ${tsMsSql('COALESCE(s.started_at, s.ended_at)')} < ?`;
    const eWhere = `${tsMsSql('e.ts')} >= ? AND ${tsMsSql('e.ts')} < ?`;
    const wParams = [window.startMs, window.endMs];
    const sessionsInWindow = tables.has('sessions')
      ? Number(db.all(`SELECT count(*) AS n FROM sessions s WHERE ${sWhere}`, wParams)[0].n)
      : 0;
    const entriesInWindow = tables.has('entries')
      ? Number(db.all(`SELECT count(*) AS n FROM entries e WHERE ${eWhere}`, wParams)[0].n)
      : 0;
    const windowed = sessionsInWindow > 0 || entriesInWindow > 0;
    result.scope = windowed ? 'window' : 'all-time-fallback';
    result.metrics = sessionMetrics(db, tables, windowed ? sWhere : '', windowed ? wParams : []);
    result.metrics.entries = windowed
      ? entriesInWindow
      : tables.has('entries') ? Number(db.all('SELECT count(*) AS n FROM entries')[0].n) : 0;
    result.fts_hits = ftsHits(db, tables, ftsQueries, windowed ? eWhere : '', windowed ? wParams : [], result.warnings);
    result.available = true;
  } catch (error) {
    result.warnings.push(`unreadable: ${clean(error.message, 160)}`);
  } finally {
    if (db) db.close();
  }
  return result;
}

// ---------------------------------------------------------------------------
// Chimera Ledger / trace metadata

function normPass(row) {
  if (typeof row.pass === 'boolean') return row.pass;
  if (typeof row.pass === 'number') return row.pass === 1;
  if (typeof row.pass === 'string') return PASSING_STATES.has(row.pass.toLowerCase());
  for (const key of ['verdict', 'status']) {
    if (typeof row[key] === 'string') return PASSING_STATES.has(row[key].toLowerCase());
  }
  return null;
}

function laneOf(row) {
  if (typeof row.lane === 'string' && row.lane) return row.lane;
  const tags = typeof row.tags === 'string' ? row.tags.split(/\s+/) : Array.isArray(row.tags) ? row.tags : [];
  const tag = tags.find((t) => typeof t === 'string' && t.startsWith('lane:'));
  return tag ? tag.slice(5) : '(none)';
}

// Classifies one record: a `chimera ledger dump` line ({table,row}) or raw trace metadata.
function classifyLedgerRecord(obj) {
  if (isPlainObject(obj) && typeof obj.table === 'string' && isPlainObject(obj.row)) {
    if (obj.table === 'traces') return ['trace', obj.row];
    if (obj.table === 'lanes') return ['lane', obj.row];
    return ['other', null];
  }
  if (!isPlainObject(obj)) return ['malformed', null];
  if ('pass_rate' in obj) return ['lane', obj];
  if ('pass' in obj || 'verified' in obj || 'verdict' in obj) return ['trace', obj];
  return ['other', null];
}

function groupRuns(traces, keyOf) {
  const groups = new Map();
  for (const t of traces) {
    const key = clean(keyOf(t) || '(none)', 120) || '(none)';
    const g = groups.get(key) ?? { key, runs: 0, passed: 0, failed: 0 };
    g.runs += 1;
    if (t.ok) g.passed += 1;
    else g.failed += 1;
    groups.set(key, g);
  }
  return [...groups.values()]
    .map((g) => ({ ...g, pass_rate: round(g.passed / g.runs) }))
    .sort((a, b) => b.runs - a.runs || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

export function summarizeLedgerRecords(records, window) {
  const traces = [];
  const lanes = [];
  let malformed = 0;
  let ignored = 0;
  for (const rec of records) {
    const [kind, row] = classifyLedgerRecord(rec);
    if (kind === 'malformed') malformed += 1;
    else if (kind === 'trace') {
      const pass = normPass(row);
      const ok = pass === true && row.verified !== false;
      traces.push({
        ok,
        pass,
        verified: typeof row.verified === 'boolean' ? row.verified : null,
        ts: toMs(row.started_at ?? row.ts ?? row.ended_at),
        lane: laneOf(row),
        model: row.model,
        harness: row.harness,
      });
    } else if (kind === 'lane') lanes.push(row);
    else ignored += 1;
  }
  const inWindow = traces.filter((t) => t.ts === null || (t.ts >= window.startMs && t.ts < window.endMs));
  const windowed = inWindow.length > 0 || traces.length === 0;
  const scoped = windowed ? inWindow : traces;
  const verified = scoped.filter((t) => t.ok).length;
  const benches = new Map();
  for (const ln of lanes) {
    const key = `${clean(ln.model || '(none)', 80)} / ${clean(ln.harness || '(none)', 80)}`;
    const b = benches.get(key) ?? { key, cells: 0, sum: 0 };
    const rate = Number(ln.pass_rate);
    if (Number.isFinite(rate)) {
      b.cells += 1;
      b.sum += rate;
    }
    benches.set(key, b);
  }
  return {
    scope: windowed ? 'window' : 'all-time-fallback',
    capsules: {
      total: scoped.length,
      verified,
      failed: scoped.length - verified,
      verification_failed: scoped.filter((t) => t.verified === false).length,
      pass_rate: scoped.length ? round(verified / scoped.length) : null,
    },
    by_lane: groupRuns(scoped, (t) => t.lane),
    by_model: groupRuns(scoped, (t) => t.model),
    by_harness: groupRuns(scoped, (t) => t.harness),
    bench: [...benches.values()]
      .filter((b) => b.cells > 0)
      .map((b) => ({ key: b.key, cells: b.cells, mean_pass_rate: round(b.sum / b.cells) }))
      .sort((a, b) => a.mean_pass_rate - b.mean_pass_rate || (a.key < b.key ? -1 : 1)),
    malformed,
    ignored,
  };
}

function parseJsonLines(text) {
  const records = [];
  for (const line of String(text).split('\n')) {
    if (!line.trim()) continue;
    try {
      records.push(JSON.parse(line));
    } catch {
      records.push(undefined);
    }
  }
  return records;
}

// Mines the Chimera Ledger: a ledger SQLite file, a JSONL file (`chimera ledger dump` output
// or trace metadata, one object per line), or `chimera --profile P ledger dump` when only a
// profile is configured.
export function mineChimeraLedger(path, { window, driver = 'auto', profile = null, chimeraBin = 'chimera', config = null, env = process.env } = {}) {
  const result = { source: 'chimera-ledger', path, available: false, kind: null, warnings: [], metrics: null };
  let records;
  try {
    if (path) {
      if (sourceMissing(path)) {
        result.warnings.push('not found; skipped');
        return result;
      }
      if (hasSqliteHeader(path)) {
        result.kind = 'sqlite';
        const db = openSqlite(path, driver);
        try {
          const tables = tableSet(db);
          if (!tables.has('traces') && !tables.has('lanes')) {
            result.warnings.push('has no traces or lanes table; skipped');
            return result;
          }
          records = [];
          if (tables.has('traces')) {
            for (const row of db.all('SELECT capsule, model, harness, runner, tags, pass, started_at FROM traces ORDER BY capsule')) {
              records.push({ table: 'traces', row: { ...row, pass: Number(row.pass) === 1 } });
            }
          }
          if (tables.has('lanes')) {
            for (const row of db.all('SELECT capsule, bench, cell, model, harness, pass_rate FROM lanes ORDER BY capsule')) {
              records.push({ table: 'lanes', row });
            }
          }
        } finally {
          db.close();
        }
      } else {
        result.kind = 'jsonl';
        records = parseJsonLines(readFileSync(path, 'utf8'));
      }
    } else if (profile) {
      result.kind = 'chimera-bin';
      const args = [...(config ? ['--config', config] : []), '--profile', profile, 'ledger', 'dump'];
      const proc = spawnSync(chimeraBin, args, {
        encoding: 'utf8',
        env,
        timeout: CHIMERA_TIMEOUT_MS,
        killSignal: 'SIGKILL',
        maxBuffer: 512 * 1024 * 1024,
      });
      if (proc.error || proc.status !== 0) {
        const why = proc.error ? proc.error.code || proc.error.message : `exit ${proc.status}`;
        result.warnings.push(`chimera ledger dump failed (${clean(why, 80)}); skipped`);
        return result;
      }
      records = parseJsonLines(proc.stdout);
    } else {
      result.warnings.push('not configured; skipped');
      return result;
    }
  } catch (error) {
    result.warnings.push(`unreadable: ${clean(error.message, 160)}`);
    return result;
  }
  result.metrics = summarizeLedgerRecords(records, window);
  if (result.metrics.malformed) result.warnings.push(`${result.metrics.malformed} malformed line(s) ignored`);
  result.available = true;
  return result;
}

// ---------------------------------------------------------------------------
// Friction

const STOPWORDS = new Set(
  ('the a an and or but of to in on at for with from by is are was were be been being it its this that these those '
    + 'i we you they he she my our your their me us them not no so too very can cant cannot could would should will '
    + 'just again still keeps keep kept when then than into over under about after before while because there here '
    + 'have has had do does did doing get gets got make makes made every each always never some any all more most '
    + 'what which who why how').split(' '),
);

// Ordered: the first theme whose pattern matches a complaint names its cluster.
const THEMES = [
  ['leak', /\b(leak\w*|secrets?|redact\w*|tenant)\b/],
  ['timeout', /\b(time ?outs?|timed? ?out|hangs?|hung|stall\w*|deadline\w*)\b/],
  ['rate-limit', /\b(rate[- ]?limit\w*|429|quota\w*|throttl\w*)\b/],
  ['auth', /\b(auth\w*|credential\w*|login|permission denied|401|403|unauthori[sz]ed)\b/],
  ['flaky', /\b(flak\w*|intermittent\w*|nondeterminis\w*)\b/],
  ['retry', /\b(retr(y|ies|ied|ying)|fallbacks?)\b/],
  ['context', /\b(context (window|limit|overflow)|truncat\w*|token limit)\b/],
  ['crash', /\b(crash\w*|panic\w*|segfault\w*|stack ?trace)\b/],
  ['merge', /\b(merge conflicts?|rebas\w*|conflicts?)\b/],
  ['slow', /\b(slow\w*|latency|sluggish|takes? forever)\b/],
  ['test', /\b(tests?|ci|lint\w*|checks?|regression\w*)\b/],
  ['config', /\b(config\w*|env vars?|environment variables?|settings?|yaml)\b/],
  ['docs', /\b(docs?|documentation|readme|unclear|confusing|undocumented)\b/],
  ['missing', /\b(missing|not found|absent|no such)\b/],
];

export function normalizeArea(area) {
  const text = String(area ?? '').toLowerCase().trim().replace(/[^a-z0-9._/-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  return text.slice(0, 60) || 'general';
}

export function frictionTheme(complaint) {
  const text = String(complaint ?? '').toLowerCase();
  for (const [theme, pattern] of THEMES) if (pattern.test(text)) return theme;
  const tokens = [];
  for (const word of text.split(/[^\p{L}\p{N}]+/u)) {
    if (word.length < 3 || STOPWORDS.has(word) || /\d/.test(word) || tokens.includes(word)) continue;
    tokens.push(word);
    if (tokens.length === 3) break;
  }
  return tokens.length ? tokens.sort().join('-') : 'general';
}

// Clusters complaints by normalized area + theme over every entry up to the window end
// (recurrence is a property of history, not of one day). A cluster seen twice or more is a
// graduation candidate.
export function mineFriction(paths, { window } = {}) {
  const list = Array.isArray(paths) ? paths : paths ? [paths] : [];
  const result = { source: 'friction', paths: list, available: false, warnings: [], entries: 0, malformed: 0, clusters: [] };
  if (!list.length) {
    result.warnings.push('not configured; skipped');
    return result;
  }
  const clusters = new Map();
  for (const path of list) {
    if (sourceMissing(path)) {
      result.warnings.push(`file not found (${clean(path, 160)}); skipped`);
      continue;
    }
    let lines;
    try {
      lines = readLines(path);
    } catch (error) {
      result.warnings.push(`file unreadable: ${clean(error.code || error.message, 80)}`);
      continue;
    }
    result.available = true;
    for (const line of lines) {
      let entry;
      try {
        entry = JSON.parse(line);
      } catch {
        result.malformed += 1;
        continue;
      }
      if (!isPlainObject(entry) || typeof entry.complaint !== 'string' || !entry.complaint.trim()) {
        result.malformed += 1;
        continue;
      }
      const ts = toMs(entry.ts);
      if (ts !== null && window && ts >= window.endMs) continue;
      result.entries += 1;
      const area = normalizeArea(entry.area);
      const theme = frictionTheme(entry.complaint);
      const key = `${area}::${theme}`;
      const c = clusters.get(key) ?? { key, area, theme, count: 0, in_window: 0, first_ts: null, last_ts: null, samples: [] };
      c.count += 1;
      if (ts !== null && window && ts >= window.startMs) c.in_window += 1;
      if (ts !== null) {
        if (c.first_ts === null || ts < c.first_ts) c.first_ts = ts;
        if (c.last_ts === null || ts > c.last_ts) c.last_ts = ts;
      }
      c.samples.push({ ts: ts ?? -Infinity, text: clean(entry.complaint, 200) });
      clusters.set(key, c);
    }
  }
  if (result.malformed) result.warnings.push(`${result.malformed} malformed line(s) ignored`);
  result.clusters = [...clusters.values()]
    .map((c) => {
      const seen = new Set();
      const samples = c.samples
        .sort((a, b) => b.ts - a.ts || (a.text < b.text ? -1 : a.text > b.text ? 1 : 0))
        .filter((s) => (seen.has(s.text) ? false : seen.add(s.text)))
        .slice(0, SAMPLE_LIMIT)
        .map((s) => s.text);
      return {
        key: c.key,
        area: c.area,
        theme: c.theme,
        count: c.count,
        in_window: c.in_window,
        recurring: c.count >= 2,
        first_ts: isoMs(c.first_ts),
        last_ts: isoMs(c.last_ts),
        samples,
      };
    })
    .sort(byCountThenKey);
  return result;
}

// ---------------------------------------------------------------------------
// Harness ledger

// Reads harness-ledger.jsonl. An id may appear many times (status updates are appended);
// the last record for an id wins. Records dated after the reflection date are ignored.
export function mineHarnessLedger(path, { date, window } = {}) {
  const result = { source: 'harness-ledger', path, available: false, warnings: [], total: 0, by_status: [], malformed: 0, active: [] };
  if (!path) {
    result.warnings.push('not configured; skipped');
    return result;
  }
  if (sourceMissing(path)) {
    result.warnings.push('not found; skipped');
    return result;
  }
  let lines;
  try {
    lines = readLines(path);
  } catch (error) {
    result.warnings.push(`unreadable: ${clean(error.code || error.message, 80)}`);
    return result;
  }
  result.available = true;
  const dayStart = date ? parseDate(date).startMs : null;
  const cutoff = window ? window.endMs : dayStart === null ? Infinity : dayStart + DAY_MS;
  const latest = new Map();
  for (const line of lines) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      result.malformed += 1;
      continue;
    }
    if (!isPlainObject(rec) || typeof rec.id !== 'string' || !rec.id.trim()) {
      result.malformed += 1;
      continue;
    }
    const recMs = toMs(rec.date);
    if (recMs !== null && recMs >= cutoff) continue;
    const prev = latest.get(rec.id);
    latest.set(rec.id, prev ? { ...prev, ...rec, date: prev.date ?? rec.date } : rec);
  }
  if (result.malformed) result.warnings.push(`${result.malformed} malformed line(s) ignored`);
  const counts = new Map();
  for (const rec of latest.values()) {
    const status = clean(String(rec.status ?? '(none)').toLowerCase(), 40) || '(none)';
    counts.set(status, (counts.get(status) ?? 0) + 1);
  }
  result.total = latest.size;
  result.by_status = [...counts.entries()].map(([key, count]) => ({ key, count })).sort(byCountThenKey);
  result.active = [...latest.values()]
    .filter((rec) => String(rec.status ?? '').toLowerCase() === 'active')
    .map((rec) => {
      const since = toMs(rec.date);
      return {
        id: clean(rec.id, 80),
        since: since === null ? null : isoMs(since).slice(0, 10),
        days_active: since === null || dayStart === null ? null : Math.max(0, Math.floor((dayStart - since) / DAY_MS)),
        critique_source: clean(rec.critique_source, 160),
        hypothesis: clean(rec.hypothesis, 240),
        mutation: clean(rec.mutation, 240),
        next_run_check: clean(rec.next_run_check, 240),
      };
    })
    .sort((a, b) => {
      const x = `${a.since ?? ''}\n${a.id}`;
      const y = `${b.since ?? ''}\n${b.id}`;
      return x < y ? -1 : x > y ? 1 : 0;
    });
  return result;
}

// ---------------------------------------------------------------------------
// Synthesis

const SEVERITY_RANK = { p1: 0, p2: 1, p3: 2 };
const OVERDUE_DAYS = 7;

function tokens(text) {
  return new Set(
    String(text ?? '')
      .toLowerCase()
      .split(/[^\p{L}\p{N}]+/u)
      .filter((w) => w.length >= 3 && !STOPWORDS.has(w)),
  );
}

// Session FTS term -> proposal shape. Terms outside the map get a generic workflow proposal.
const FTS_PROPOSALS = {
  timeout: ['harness', 'Budget and surface timeouts in agent sessions', 'Find the step that times out in the sampled sessions; give it an explicit time budget and a loud failure instead of a silent hang.'],
  retry: ['harness', 'Reduce retry and fallback churn in agent sessions', 'Identify what the sampled sessions retry or fall back from; fix the root cause or make the fallback the primary path.'],
  fallback: ['harness', 'Reduce retry and fallback churn in agent sessions', 'Identify what the sampled sessions retry or fall back from; fix the root cause or make the fallback the primary path.'],
  error: ['check', 'Turn recurring session failures into a regression check', 'Reproduce the most common failure from the sampled sessions as a failing test or gate, then fix it.'],
  fail: ['check', 'Turn recurring session failures into a regression check', 'Reproduce the most common failure from the sampled sessions as a failing test or gate, then fix it.'],
  regression: ['check', 'Turn recurring session failures into a regression check', 'Reproduce the most common failure from the sampled sessions as a failing test or gate, then fix it.'],
  leak: ['check', 'Gate leak mentions found in session transcripts', 'Audit the sampled sessions for exposed secrets or tenant data; add the pattern to the leak gate and rotate anything exposed.'],
  blocked: ['workflow', 'Unblock recurring blocked steps in agent sessions', 'List what blocked the sampled sessions; automate, pre-provision, or remove that step from the workflow.'],
  friction: ['workflow', 'Unblock recurring blocked steps in agent sessions', 'List what blocked the sampled sessions; automate, pre-provision, or remove that step from the workflow.'],
};

function frictionCategory(cluster) {
  const area = cluster.area;
  if (/skill|prompt|instruction|docs?\b/.test(area) || cluster.theme === 'docs') return 'skill';
  if (['test', 'leak', 'crash', 'flaky'].includes(cluster.theme)) return 'check';
  if (/harness|model|lane|agent|runner|sandbox/.test(area) || ['timeout', 'rate-limit', 'retry', 'context'].includes(cluster.theme)) return 'harness';
  return 'workflow';
}

function frictionNextAction(category, cluster) {
  const { area, theme } = cluster;
  switch (category) {
    case 'check':
      return `Add a deterministic check (test, lint, or gate) in ${area} that fails on the "${theme}" pattern, then mark the friction entries resolved.`;
    case 'harness':
      return `Mutate the ${area} harness (budget, retry, or routing) to remove the "${theme}" failure mode; log it in harness-ledger.jsonl as an active experiment with a next_run_check.`;
    case 'skill':
      return `Write or amend the ${area} skill or instructions so agents avoid the "${theme}" pattern; cite the friction entries.`;
    default:
      return `Change the ${area} workflow so the "${theme}" step is automated or removed; confirm in the next reflection that the friction stopped.`;
  }
}

function makeProposal({ category, title, severity, evidence, target, next_action, source, refs = [] }) {
  return {
    id: proposalId(category, title),
    category,
    severity,
    title,
    target,
    evidence_count: evidence,
    next_action,
    source,
    evidence: refs.slice(0, SAMPLE_LIMIT),
  };
}

function lesson(source, text, evidence) {
  return { id: sha256Hex(`lesson\n${source}\n${text}`).slice(0, 12), source, text, evidence_count: evidence };
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function pct(rate) {
  return rate === null || rate === undefined ? 'n/a' : `${Math.round(rate * 100)}%`;
}

// Reviews each active harness experiment against today's evidence: friction in the window
// whose theme overlaps the experiment's own words contradicts it; one active for a
// week or more without a verdict is overdue.
export function reviewExperiments(active, frictionClusters = []) {
  return active.map((exp) => {
    const words = tokens(`${exp.critique_source} ${exp.hypothesis} ${exp.mutation}`);
    const contrary = frictionClusters
      .filter((c) => c.in_window > 0)
      .filter((c) => [...tokens(c.theme.replace(/-/g, ' '))].some((w) => words.has(w)))
      .map((c) => c.key)
      .sort();
    let verdict = 'pending';
    let reason = `Run the next-run check: ${exp.next_run_check || '(none recorded)'}`;
    if (contrary.length) {
      verdict = 'contradicted';
      reason = `Friction in the window still matches this experiment (${contrary.join(', ')}).`;
    } else if (exp.days_active !== null && exp.days_active >= OVERDUE_DAYS) {
      verdict = 'overdue';
      reason = `Active for ${exp.days_active} days without a verdict; conclude it.`;
    }
    return { ...exp, review: { verdict, reason, evidence: contrary } };
  });
}

function mergeProposals(list) {
  const byId = new Map();
  for (const p of list) {
    const prev = byId.get(p.id);
    if (!prev) {
      byId.set(p.id, { ...p, evidence: [...p.evidence] });
      continue;
    }
    prev.evidence_count += p.evidence_count;
    if (SEVERITY_RANK[p.severity] < SEVERITY_RANK[prev.severity]) prev.severity = p.severity;
    for (const ref of p.evidence) if (prev.evidence.length < SAMPLE_LIMIT && !prev.evidence.includes(ref)) prev.evidence.push(ref);
  }
  return [...byId.values()].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.evidence_count - a.evidence_count || (a.id < b.id ? -1 : 1),
  );
}

// Pure: turns mined sources into the reflection report (no I/O, no clock).
export function synthesizeReflection({ date, window, session, ledger, friction, harness, maxProposals = DEFAULTS.maxProposals }) {
  const lessons = [];
  const candidates = [];

  // Sessions.
  const sm = session?.available ? session.metrics : null;
  if (sm && sm.total > 0) {
    const where = session.scope === 'window' ? 'in the window' : 'in the whole archive (window was empty)';
    lessons.push(lesson('session-db', `${sm.failing} of ${sm.total} sessions failed ${where} (${pct(sm.failure_rate)}).`, sm.total));
    if (sm.failing >= 2 && sm.failure_rate >= 0.2) {
      candidates.push(makeProposal({
        category: 'workflow',
        title: 'Triage failing agent sessions',
        severity: sm.failure_rate >= 0.5 ? 'p1' : 'p2',
        evidence: sm.failing,
        target: 'sessions',
        next_action: 'Read the failing sessions listed in reflection.md, group them by cause, and open one fix per cause.',
        source: 'session-db',
        refs: sm.failing_sessions.map((s) => `session:${s.id}`),
      }));
    }
    for (const m of sm.model_failures ?? []) {
      if (m.key === '(none)' || m.failing < 2 || m.failure_rate < 0.5) continue;
      lessons.push(lesson('session-db', `Model ${m.key} failed ${m.failing} of ${m.count} sessions (${pct(m.failure_rate)}).`, m.count));
      candidates.push(makeProposal({
        category: 'harness',
        title: `Review routing for model ${m.key}`,
        severity: m.failure_rate >= 0.75 ? 'p1' : 'p2',
        evidence: m.failing,
        target: `model:${m.key}`,
        next_action: `Compare ${m.key} against another model on the failing sessions; reroute or adjust its harness settings if it keeps losing.`,
        source: 'session-db',
      }));
    }
    const d = sm.duration;
    if (d.count >= 3 && d.median_ms && d.max_ms >= 3 * d.median_ms && d.max_ms >= 10 * 60 * 1000) {
      lessons.push(lesson('session-db', `Slowest session took ${Math.round(d.max_ms / 60000)} min against a median of ${Math.round(d.median_ms / 60000)} min.`, d.count));
      candidates.push(makeProposal({
        category: 'workflow',
        title: 'Investigate slow agent sessions',
        severity: 'p3',
        evidence: sm.slow_sessions.length,
        target: 'sessions',
        next_action: 'Look at where the slowest sessions spent their time and cut or parallelize that step.',
        source: 'session-db',
        refs: sm.slow_sessions.map((s) => `session:${s.id}`),
      }));
    }
  } else if (sm) {
    lessons.push(lesson('session-db', 'The session archive has no sessions yet.', 0));
  }
  for (const hit of session?.fts_hits ?? []) {
    if (!hit.hits) continue;
    lessons.push(lesson('session-db', `"${hit.term}" appeared ${plural(hit.hits, 'time')} across ${plural(hit.sessions, 'session')}.`, hit.hits));
    const leak = hit.term.toLowerCase() === 'leak';
    if (hit.sessions < 2 && !leak) continue;
    const [category, title, next] = FTS_PROPOSALS[hit.term.toLowerCase()] ?? [
      'workflow',
      `Investigate recurring "${hit.term}" signals in sessions`,
      `Read the sampled "${hit.term}" snippets and decide whether a check, a harness change, or a skill fixes them.`,
    ];
    candidates.push(makeProposal({
      category,
      title,
      severity: leak || hit.sessions >= 3 ? 'p1' : 'p2',
      evidence: hit.hits,
      target: 'sessions',
      next_action: next,
      source: 'session-db',
      refs: hit.samples.map((s) => `session:${s.session_id}`),
    }));
  }

  // Chimera Ledger.
  const lm = ledger?.available ? ledger.metrics : null;
  if (lm && lm.capsules.total > 0) {
    const where = lm.scope === 'window' ? 'in the window' : 'all-time (window was empty)';
    lessons.push(lesson('chimera-ledger', `${lm.capsules.verified} of ${lm.capsules.total} capsules passed and verified ${where} (${pct(lm.capsules.pass_rate)}).`, lm.capsules.total));
    for (const [dim, groups] of [['lane', lm.by_lane], ['model', lm.by_model], ['harness', lm.by_harness]]) {
      for (const g of groups) {
        if (g.key === '(none)' || g.runs < 2 || g.pass_rate >= 0.5) continue;
        candidates.push(makeProposal({
          category: 'harness',
          title: `Restore pass rate for ${dim} ${g.key}`,
          severity: g.pass_rate < 0.25 ? 'p1' : 'p2',
          evidence: g.failed,
          target: `${dim}:${g.key}`,
          next_action: `Open the failing capsules for ${dim} ${g.key} with 'chimera trail' and fix the dominant failure before routing more work to it.`,
          source: 'chimera-ledger',
        }));
      }
    }
  }

  // Friction.
  for (const c of friction?.clusters ?? []) {
    if (!c.recurring) continue;
    lessons.push(lesson('friction', `Friction "${c.theme}" in ${c.area} recurred ${plural(c.count, 'time')} (${c.in_window} in the window).`, c.count));
    const category = frictionCategory(c);
    candidates.push(makeProposal({
      category,
      title: `Graduate recurring ${c.theme} friction in ${c.area}`,
      severity: 'p1',
      evidence: c.count,
      target: c.area,
      next_action: frictionNextAction(category, c),
      source: 'friction',
      refs: [`friction:${c.key}`],
    }));
  }

  // Harness experiments.
  const reviewed = reviewExperiments(harness?.active ?? [], friction?.clusters ?? []);
  for (const exp of reviewed) {
    const age = exp.days_active === null ? '' : ` for ${exp.days_active} days`;
    lessons.push(lesson('harness-ledger', `Experiment ${exp.id} active${age}: ${exp.review.verdict}. ${exp.review.reason}`, 1));
    if (exp.review.verdict === 'contradicted') {
      candidates.push(makeProposal({
        category: 'harness',
        title: `Revert or revise harness experiment ${exp.id}`,
        severity: 'p1',
        evidence: exp.review.evidence.length,
        target: `experiment:${exp.id}`,
        next_action: `Run its check (${exp.next_run_check || 'none recorded'}); friction persists, so revert the mutation or revise it and record the verdict in harness-ledger.jsonl.`,
        source: 'harness-ledger',
        refs: exp.review.evidence.map((k) => `friction:${k}`),
      }));
    } else if (exp.review.verdict === 'overdue') {
      candidates.push(makeProposal({
        category: 'harness',
        title: `Conclude harness experiment ${exp.id}`,
        severity: 'p2',
        evidence: 1,
        target: `experiment:${exp.id}`,
        next_action: `Run its check (${exp.next_run_check || 'none recorded'}) and record kept or reverted in harness-ledger.jsonl.`,
        source: 'harness-ledger',
      }));
    }
  }

  if (!lessons.length) lessons.push(lesson('reflect', 'No signals in any source for this window.', 0));
  const merged = mergeProposals(candidates);
  const sources = [session, ledger, friction, harness].filter(Boolean).map((s) => ({
    source: s.source,
    available: Boolean(s.available),
    ...(s.scope ? { scope: s.scope } : {}),
    ...(s.kind ? { kind: s.kind } : {}),
    warnings: s.warnings ?? [],
  }));
  return {
    schema: SCHEMA,
    date,
    window: { start: window.start, end: window.end, hours: window.hours },
    sources,
    metrics: {
      sessions: sm ? { scope: session.scope, ...sm } : null,
      ledger: lm,
      friction: friction ? { entries: friction.entries, malformed: friction.malformed, clusters: friction.clusters.length } : null,
      harness: harness ? { total: harness.total, by_status: harness.by_status, active: harness.active.length } : null,
    },
    fts_hits: session?.fts_hits ?? [],
    friction_clusters: friction?.clusters ?? [],
    active_experiments: reviewed,
    lessons,
    proposals: merged.slice(0, maxProposals),
    proposals_total: merged.length,
    proposals_dropped: Math.max(0, merged.length - maxProposals),
  };
}

// ---------------------------------------------------------------------------
// Rendering

function mdCell(text) {
  return String(text ?? '').replace(/\|/g, '\\|').replace(/`/g, "'");
}

function code(text) {
  return `\`${String(text ?? '').replace(/`/g, "'")}\``;
}

export function renderMarkdown(report) {
  const out = [];
  const p = report.proposals;
  const available = report.sources.filter((s) => s.available).length;
  out.push(`# Daily reflection — ${report.date}`, '');
  out.push(`_Window ${report.window.start} → ${report.window.end} (${report.window.hours} h) · ${available} of ${report.sources.length} sources read · ${p.length} proposal${p.length === 1 ? '' : 's'}_`, '');

  out.push('## In brief', '');
  for (const l of report.lessons) out.push(`- ${mdCell(l.text)}`);
  out.push('');

  out.push('## Proposals', '');
  if (!p.length) out.push('Nothing to change today.', '');
  for (const prop of p) {
    out.push(`### ${prop.severity.toUpperCase()} · ${prop.category} · ${mdCell(prop.title)}`, '');
    out.push(`${mdCell(prop.next_action)}`, '');
    out.push(`- ID ${code(prop.id)} · target ${code(prop.target)} · evidence ${prop.evidence_count} · from ${prop.source}`);
    if (prop.evidence.length) out.push(`- Evidence: ${prop.evidence.map(code).join(', ')}`);
    out.push('');
  }
  if (report.proposals_dropped) out.push(`_${report.proposals_dropped} lower-ranked proposal(s) held back by --max-proposals._`, '');

  const sm = report.metrics.sessions;
  if (sm) {
    out.push('## Sessions', '');
    out.push(`${sm.total} sessions, ${sm.failing} failing (${pct(sm.failure_rate)}), ${sm.entries} entries · scope ${sm.scope}.`, '');
    const top = (list) => list.slice(0, 5).map((g) => `${mdCell(g.key)} ${g.count}`).join(' · ') || '—';
    out.push(`- Status: ${top(sm.by_status)}`, `- Verdict: ${top(sm.by_verdict)}`, `- Model: ${top(sm.by_model)}`, `- Repo: ${top(sm.by_repo)}`, '');
    if (sm.failing_sessions?.length) {
      out.push('Failing:', '');
      for (const s of sm.failing_sessions) out.push(`- ${code(s.id)} ${mdCell(s.title) || '(untitled)'} — ${mdCell(s.status || s.verdict)}${s.model ? `, ${mdCell(s.model)}` : ''}`);
      out.push('');
    }
  }
  const hits = report.fts_hits.filter((h) => h.hits);
  if (hits.length) {
    out.push('## Failure language', '');
    for (const h of hits) {
      out.push(`- **${mdCell(h.term)}** — ${plural(h.hits, 'hit')} in ${plural(h.sessions, 'session')}`);
      for (const s of h.samples) out.push(`  - ${code(s.session_id)} ${code(s.snippet)}`);
    }
    out.push('');
  }
  const lm = report.metrics.ledger;
  if (lm) {
    out.push('## Chimera ledger', '');
    out.push(`${lm.capsules.verified} of ${lm.capsules.total} capsules passed (${pct(lm.capsules.pass_rate)}); ${lm.capsules.verification_failed} failed verification · scope ${lm.scope}.`, '');
    for (const [label, groups] of [['Lane', lm.by_lane], ['Model', lm.by_model], ['Harness', lm.by_harness]]) {
      if (groups.length) out.push(`- ${label}: ${groups.slice(0, 6).map((g) => `${mdCell(g.key)} ${g.passed}/${g.runs}`).join(' · ')}`);
    }
    if (lm.bench.length) out.push(`- Bench: ${lm.bench.slice(0, 6).map((b) => `${mdCell(b.key)} ${pct(b.mean_pass_rate)}`).join(' · ')}`);
    out.push('');
  }
  if (report.friction_clusters.length) {
    out.push('## Friction', '');
    for (const c of report.friction_clusters.slice(0, 12)) {
      out.push(`- ${c.recurring ? '**recurring** ' : ''}${code(c.key)} ×${c.count} (${c.in_window} in window) — ${mdCell(c.samples[0] ?? '')}`);
    }
    out.push('');
  }
  if (report.active_experiments.length) {
    out.push('## Harness experiments under review', '');
    for (const e of report.active_experiments) {
      out.push(`- ${code(e.id)} since ${e.since ?? '?'} — **${e.review.verdict}**. ${mdCell(e.review.reason)}`);
      if (e.hypothesis) out.push(`  - Hypothesis: ${mdCell(e.hypothesis)}`);
      if (e.mutation) out.push(`  - Mutation: ${mdCell(e.mutation)}`);
    }
    out.push('');
  }
  out.push('## Sources', '');
  for (const s of report.sources) {
    const state = s.available ? `read${s.scope ? ` (${s.scope})` : ''}` : 'skipped';
    out.push(`- ${s.source}: ${state}${s.warnings.length ? ` — ${mdCell(s.warnings.join('; '))}` : ''}`);
  }
  out.push('');
  return `${out.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
}

// ---------------------------------------------------------------------------
// Durable writes

function writeAtomic(path, text) {
  const temp = `${path}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temp, text, { flag: 'wx', mode: 0o600 });
    const fd = openSync(temp, 'r');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, path);
  } finally {
    rmSync(temp, { force: true });
  }
}

function checkOutDir(outDir) {
  if (!outDir) return 'out-dir is required';
  try {
    if (!statSync(outDir).isDirectory()) return `out-dir is not a directory: ${outDir}`;
    return null;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    return `out-dir unusable (${outDir}): ${error.code || error.message}`;
  }
}

export function writeArtifacts(outDir, report) {
  const dayDir = join(outDir, report.date);
  mkdirSync(dayDir, { recursive: true, mode: 0o700 });
  if (!statSync(dayDir).isDirectory()) throw new Error(`not a directory: ${dayDir}`);
  const files = {
    reflection_json: join(dayDir, 'reflection.json'),
    reflection_md: join(dayDir, 'reflection.md'),
    proposals_json: join(dayDir, 'proposals.json'),
  };
  writeAtomic(files.reflection_json, `${JSON.stringify(report, null, 2)}\n`);
  writeAtomic(files.reflection_md, renderMarkdown(report));
  writeAtomic(
    files.proposals_json,
    `${JSON.stringify({ schema: PROPOSALS_SCHEMA, date: report.date, window: report.window, proposals: report.proposals }, null, 2)}\n`,
  );
  return { dir: dayDir, ...files };
}

// Holds an exclusive flock(1) on `${path}.lock` for the duration of work(). The child locks
// the inherited open file description, which this process keeps until close.
function withLock(path, work) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const flock = FLOCK_CANDIDATES.find((candidate) => existsSync(candidate));
  if (!flock) throw new Error('queue lock unavailable: flock(1) not found');
  const fd = openSync(`${path}.lock`, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  try {
    fchmodSync(fd, 0o600);
    const result = spawnSync(flock, ['-w', '10', '3'], {
      stdio: ['ignore', 'ignore', 'ignore', fd],
      timeout: 11000,
      killSignal: 'SIGKILL',
    });
    if (result.status !== 0) throw new Error('queue lock unavailable');
    return work();
  } finally {
    closeSync(fd);
  }
}

function readQueue(text) {
  if (text && !text.endsWith('\n')) throw new Error('queue file ends in an incomplete record');
  const latest = new Map();
  for (const line of text.split('\n').slice(0, -1)) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      throw new Error('queue file holds a malformed record');
    }
    if (!isPlainObject(rec) || typeof rec.id !== 'string' || !rec.id) throw new Error('queue file holds a record without an id');
    latest.set(rec.id, { ...(latest.get(rec.id) ?? {}), ...rec });
  }
  return latest;
}

// Appends actionable proposals (p1/p2 by default) to a JSONL queue under an exclusive lock,
// skipping any id the queue already holds open. A proposal whose queued record is closed
// (done/closed/resolved) is queued again only when it recurs on a later date. Refuses a
// symlinked or malformed queue (fail closed).
export function queueProposals(queueFile, proposals, { date, severities = ACTIONABLE } = {}) {
  const appended = [];
  const skipped = [];
  withLock(queueFile, () => {
    let fd;
    try {
      try {
        fd = openSync(queueFile, constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_RDWR | constants.O_APPEND);
      } catch (error) {
        if (error.code === 'ELOOP') throw new Error('queue file is a symlink');
        if (error.code !== 'ENOENT') throw error;
      }
      let existing = new Map();
      if (fd !== undefined) {
        if (!fstatSync(fd).isFile()) throw new Error('queue file is not a regular file');
        existing = readQueue(readFileSync(fd, 'utf8'));
      }
      const lines = [];
      for (const p of proposals) {
        if (!severities.includes(p.severity)) continue;
        const prev = existing.get(p.id);
        const status = String(prev?.status ?? 'pending').toLowerCase();
        if (prev && (!CLOSED_QUEUE_STATES.has(status) || String(prev.date ?? '') >= date)) {
          skipped.push({ id: p.id, reason: CLOSED_QUEUE_STATES.has(status) ? 'closed' : 'open' });
          continue;
        }
        const record = {
          schema: QUEUE_SCHEMA,
          id: p.id,
          status: 'pending',
          date,
          category: p.category,
          severity: p.severity,
          title: p.title,
          target: p.target,
          next_action: p.next_action,
          evidence_count: p.evidence_count,
          source: 'chimera-reflect',
        };
        lines.push(`${JSON.stringify(record)}\n`);
        existing.set(p.id, record);
        appended.push(p.id);
      }
      if (!lines.length) return;
      if (fd === undefined) {
        fd = openSync(queueFile, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW, 0o600);
      }
      fchmodSync(fd, 0o600);
      writeFileSync(fd, lines.join(''));
      fsyncSync(fd);
      const dir = openSync(dirname(queueFile), constants.O_RDONLY | constants.O_DIRECTORY);
      try {
        fsyncSync(dir);
      } finally {
        closeSync(dir);
      }
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  });
  return { appended, skipped };
}

// ---------------------------------------------------------------------------
// Dispatch

// Runs the operator's command once per proposal through /bin/sh -c. The proposal never
// enters the command string: it arrives as CHIMERA_REFLECT_PROPOSAL_* variables and as one
// JSON line on stdin. Stops at the first failure (a broken command must not fan out).
export function dispatchProposals(cmd, proposals, { date, timeoutSec = DEFAULTS.dispatchTimeoutSec, env = process.env } = {}) {
  const results = [];
  let failed = false;
  for (const p of proposals) {
    if (failed) {
      results.push({ id: p.id, ok: false, skipped: true, error: 'not dispatched: an earlier dispatch failed' });
      continue;
    }
    const started = Date.now();
    const proc = spawnSync('/bin/sh', ['-c', cmd], {
      input: `${JSON.stringify({ date, ...p })}\n`,
      encoding: 'utf8',
      env: {
        ...env,
        CHIMERA_REFLECT_PROPOSAL_ID: p.id,
        CHIMERA_REFLECT_PROPOSAL_CATEGORY: p.category,
        CHIMERA_REFLECT_PROPOSAL_SEVERITY: p.severity,
        CHIMERA_REFLECT_PROPOSAL_TITLE: p.title,
        CHIMERA_REFLECT_PROPOSAL_TARGET: p.target,
        CHIMERA_REFLECT_PROPOSAL_NEXT_ACTION: p.next_action,
        CHIMERA_REFLECT_PROPOSAL_DATE: date,
      },
      timeout: timeoutSec * 1000,
      killSignal: 'SIGKILL',
      maxBuffer: 8 * 1024 * 1024,
    });
    const ok = !proc.error && proc.status === 0;
    const error = proc.error
      ? (proc.error.code === 'ETIMEDOUT' ? `timed out after ${timeoutSec}s` : clean(proc.error.code || proc.error.message, 120))
      : proc.status !== 0 ? `exit ${proc.status ?? proc.signal}` : null;
    results.push({
      id: p.id,
      ok,
      exit_code: proc.status,
      duration_ms: Date.now() - started,
      error,
      stdout_tail: clean(String(proc.stdout ?? '').slice(-600), 600),
      stderr_tail: clean(String(proc.stderr ?? '').slice(-600), 600),
    });
    if (!ok) failed = true;
  }
  return { ok: !failed, results };
}

// ---------------------------------------------------------------------------
// Orchestration

// Runs one daily reflection. Returns { exitCode, output } where exitCode is 0 (ok),
// 1 (fail closed: out-dir, artifact, queue, or dispatch failure), or 2 (usage).
export function runDailyReflection(options = {}) {
  const env = options.env ?? process.env;
  const home = options.home ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  const now = options.now ?? Date.now();
  let s;
  try {
    s = resolveSettings(options, env, home, cwd, now);
  } catch (error) {
    if (error instanceof UsageError) return { exitCode: 2, output: { ok: false, error: error.message } };
    throw error;
  }
  const errors = [];
  const outDirError = checkOutDir(s.outDir);
  if (outDirError) {
    return { exitCode: 1, output: { ok: false, date: s.date, dry_run: s.dryRun, error: clean(outDirError, 400) } };
  }

  const session = mineSessionArchive(s.sessionDb, { window: s.window, ftsQueries: s.ftsQueries, driver: s.sqliteDriver });
  const ledger = mineChimeraLedger(s.chimeraLedger, {
    window: s.window,
    driver: s.sqliteDriver,
    profile: s.profile,
    chimeraBin: s.chimeraBin,
    config: s.config,
    env,
  });
  const friction = mineFriction(s.friction, { window: s.window });
  const harness = mineHarnessLedger(s.harnessLedger, { date: s.date, window: s.window });
  const report = synthesizeReflection({ date: s.date, window: s.window, session, ledger, friction, harness, maxProposals: s.maxProposals });
  const actionable = report.proposals.filter((p) => ACTIONABLE.includes(p.severity));

  const output = {
    ok: true,
    dry_run: s.dryRun,
    ...report,
    warnings: report.sources.flatMap((src) => src.warnings.map((w) => `${src.source}: ${w}`)),
    artifacts: { dir: join(s.outDir, s.date), written: false },
    queue: { file: s.queueFile, appended: [], skipped: [] },
    dispatch: { requested: s.dispatch, ran: false, results: [] },
  };

  if (s.dryRun) {
    output.queue.would_consider = actionable.map((p) => p.id);
    output.dispatch.reason = 'dry-run';
    return { exitCode: 0, output };
  }

  try {
    output.artifacts = { ...writeArtifacts(s.outDir, report), written: true };
  } catch (error) {
    errors.push(`artifacts not written: ${clean(error.code || error.message, 200)}`);
  }

  let toDispatch = actionable;
  if (s.queueFile && !errors.length) {
    try {
      const q = queueProposals(s.queueFile, report.proposals, { date: s.date });
      output.queue.appended = q.appended;
      output.queue.skipped = q.skipped;
      toDispatch = actionable.filter((p) => q.appended.includes(p.id));
    } catch (error) {
      errors.push(`queue not updated: ${clean(error.code || error.message, 200)}`);
    }
  }

  if (!s.dispatch) {
    output.dispatch.reason = 'not requested (queue-only)';
  } else if (errors.length) {
    output.dispatch.reason = 'skipped: an earlier step failed';
  } else if (!toDispatch.length) {
    output.dispatch.reason = 'nothing new to dispatch';
  } else {
    const d = dispatchProposals(s.dispatchCmd, toDispatch, { date: s.date, timeoutSec: s.dispatchTimeoutSec, env });
    output.dispatch.ran = true;
    output.dispatch.results = d.results;
    if (!d.ok) errors.push('dispatch failed');
    try {
      writeAtomic(join(output.artifacts.dir, 'dispatch.json'), `${JSON.stringify({ schema: DISPATCH_SCHEMA, date: s.date, ...d }, null, 2)}\n`);
    } catch (error) {
      errors.push(`dispatch record not written: ${clean(error.code || error.message, 200)}`);
    }
  }

  if (errors.length) {
    output.ok = false;
    output.errors = errors;
  }
  return { exitCode: errors.length ? 1 : 0, output };
}

// ---------------------------------------------------------------------------
// CLI

export const USAGE = `usage: chimera-reflect [options]

Mines one window of agent evidence and writes a daily reflection.

  --date YYYY-MM-DD        reflection date (default: today, UTC)
  --window-hours N         window ending at the close of --date, or now (default 24)
  --session-db PATH        session archive SQLite (sessions, entries, entries_fts)
  --chimera-ledger PATH    Chimera ledger SQLite, or ledger dump / trace metadata JSONL
  --profile NAME           without --chimera-ledger: read 'chimera --profile NAME ledger dump'
  --config PATH            chimera config passed with --profile
  --chimera-bin PATH       chimera executable (default: chimera on PATH)
  --friction PATHS         friction.jsonl, comma-separated for several
  --harness-ledger PATH    harness-ledger.jsonl
  --out-dir DIR            artifacts go to DIR/<date>/ (default ./reflections)
  --queue-file PATH        JSONL queue for new p1/p2 proposals (deduplicated by id)
  --dispatch               run --dispatch-cmd once per newly queued proposal
  --dispatch-cmd CMD       /bin/sh command; proposal arrives as env + stdin JSON
  --dispatch-timeout-sec N per-dispatch time limit (default 300)
  --max-proposals N        cap on proposals written, queued, or dispatched (default 5)
  --fts-queries CSV        failure vocabulary for FTS5 mining
  --sqlite-driver MODE     auto | node | cli (default auto)
  --dry-run                mine and synthesize only: write nothing, dispatch nothing
  --json                   print the full result as JSON
  -h, --help               this text

Every value flag falls back to CHIMERA_REFLECT_<NAME>. Exit: 0 ok, 1 failed closed, 2 usage.
`;

function summaryText(out) {
  const lines = [];
  lines.push(`chimera-reflect ${out.date}  window ${out.window.start} .. ${out.window.end}${out.dry_run ? '  (dry-run)' : ''}`);
  lines.push(`sources: ${out.sources.map((src) => `${src.source} ${src.available ? 'read' : 'skipped'}`).join(', ')}`);
  const sev = (k) => out.proposals.filter((p) => p.severity === k).length;
  lines.push(`lessons: ${out.lessons.length}  proposals: ${out.proposals.length} (p1 ${sev('p1')}, p2 ${sev('p2')}, p3 ${sev('p3')})${out.proposals_dropped ? `, ${out.proposals_dropped} held back` : ''}`);
  for (const p of out.proposals) lines.push(`  [${p.severity}] ${p.category.padEnd(8)} ${p.id}  ${p.title}`);
  lines.push(`artifacts: ${out.artifacts.dir}${out.artifacts.written ? '' : ' (not written)'}`);
  if (out.queue.file) lines.push(`queue: +${out.queue.appended.length} new, ${out.queue.skipped.length} already queued`);
  lines.push(`dispatch: ${out.dispatch.ran ? `${out.dispatch.results.filter((r) => r.ok).length}/${out.dispatch.results.length} ok` : out.dispatch.reason}`);
  return `${lines.join('\n')}\n`;
}

export function main(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env, now } = {}) {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        help: { type: 'boolean', short: 'h', default: false },
        json: { type: 'boolean', default: false },
        'dry-run': { type: 'boolean', default: false },
        dispatch: { type: 'boolean', default: false },
        date: { type: 'string' },
        'window-hours': { type: 'string' },
        'session-db': { type: 'string' },
        'chimera-ledger': { type: 'string' },
        'chimera-bin': { type: 'string' },
        profile: { type: 'string' },
        config: { type: 'string' },
        friction: { type: 'string' },
        'harness-ledger': { type: 'string' },
        'out-dir': { type: 'string' },
        'queue-file': { type: 'string' },
        'dispatch-cmd': { type: 'string' },
        'dispatch-timeout-sec': { type: 'string' },
        'max-proposals': { type: 'string' },
        'fts-queries': { type: 'string' },
        'sqlite-driver': { type: 'string' },
      },
    }));
  } catch (error) {
    stderr.write(`chimera-reflect: ${error.message}\n${USAGE}`);
    return 2;
  }
  if (values.help) {
    stdout.write(USAGE);
    return 0;
  }
  const { exitCode, output } = runDailyReflection({
    env,
    now,
    date: values.date,
    windowHours: values['window-hours'],
    sessionDb: values['session-db'],
    chimeraLedger: values['chimera-ledger'],
    chimeraBin: values['chimera-bin'],
    profile: values.profile,
    config: values.config,
    friction: values.friction,
    harnessLedger: values['harness-ledger'],
    outDir: values['out-dir'],
    queueFile: values['queue-file'],
    dispatchCmd: values['dispatch-cmd'],
    dispatchTimeoutSec: values['dispatch-timeout-sec'],
    maxProposals: values['max-proposals'],
    ftsQueries: values['fts-queries'],
    sqliteDriver: values['sqlite-driver'],
    // Booleans: a passed flag wins; otherwise the env fallback applies.
    dryRun: values['dry-run'] || undefined,
    dispatch: values.dispatch || undefined,
  });
  if (exitCode === 2) {
    stderr.write(`chimera-reflect: ${output.error}\n${USAGE}`);
    return 2;
  }
  for (const w of output.warnings ?? []) stderr.write(`chimera-reflect: warning: ${w}\n`);
  for (const e of output.errors ?? []) stderr.write(`chimera-reflect: error: ${e}\n`);
  if (output.error) stderr.write(`chimera-reflect: error: ${output.error}\n`);
  if (values.json) stdout.write(`${JSON.stringify(output, null, 2)}\n`);
  else if (output.sources) stdout.write(summaryText(output));
  return exitCode;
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
