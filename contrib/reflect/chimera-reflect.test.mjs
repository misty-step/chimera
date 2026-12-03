// Run: node --test contrib/reflect/chimera-reflect.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULTS,
  PROPOSAL_ID_PATTERN,
  ftsPhrase,
  frictionTheme,
  main,
  mineChimeraLedger,
  mineFriction,
  mineHarnessLedger,
  mineSessionArchive,
  proposalId,
  queueProposals,
  redact,
  resolveSettings,
  runDailyReflection,
  synthesizeReflection,
} from './chimera-reflect.mjs';

const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite');
const script = fileURLToPath(new URL('./chimera-reflect.mjs', import.meta.url));
const servicePath = fileURLToPath(new URL('./chimera-reflect.service', import.meta.url));
const timerPath = fileURLToPath(new URL('./chimera-reflect.timer', import.meta.url));
const envExamplePath = fileURLToPath(new URL('./reflect.env.example', import.meta.url));

// Reflection date 2026-11-30: the default 24 h window is [2026-11-30T00:00Z, 2026-12-01T00:00Z).
const DATE = '2026-11-30';
const NOW = Date.UTC(2026, 11, 3, 8, 30);
const IN = (h, m = 0) => `2026-11-30T${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:00.000Z`;
const BEFORE = '2026-11-20T10:00:00.000Z';
const FAKE_TOKEN = `sk-${'a1B2c3D4'.repeat(4)}`;

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('CHIMERA_REFLECT_')) delete env[key];
  return { ...env, ...extra };
}

function sandbox(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), `chimera-reflect-${prefix}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function window(date = DATE, hours = 24) {
  return resolveSettings({ date, windowHours: String(hours) }, {}, '/nonexistent', '/', NOW).window;
}

// A session archive with the documented schema: entries_fts rowids match entries rowids.
function makeSessionDb(path, { sessions = [], entries = [] } = {}) {
  rmSync(path, { force: true });
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE sessions(id TEXT PRIMARY KEY, source TEXT, domain TEXT, repo TEXT, title TEXT, status TEXT, verdict TEXT,
      pr_url TEXT, model TEXT, started_at TEXT, ended_at TEXT, duration_ms INTEGER, entry_count INTEGER);
    CREATE TABLE entries(id INTEGER PRIMARY KEY, session_id TEXT, seq INTEGER, kind TEXT, domain TEXT, ts TEXT,
      duration_ms INTEGER, text TEXT);
    CREATE VIRTUAL TABLE entries_fts USING fts5(text);
  `);
  const s = db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
  for (const x of sessions) {
    s.run(x.id, 'agent', 'code', x.repo ?? 'acme/example', x.title ?? x.id, x.status ?? 'done', x.verdict ?? null, null,
      x.model ?? 'model-a', x.started_at, x.ended_at ?? null, x.duration_ms ?? null, 0);
  }
  const e = db.prepare('INSERT INTO entries VALUES (?,?,?,?,?,?,?,?)');
  const f = db.prepare('INSERT INTO entries_fts(rowid, text) VALUES (?, ?)');
  entries.forEach((x, i) => {
    e.run(i + 1, x.session_id, i, x.kind ?? 'output', 'code', x.ts, null, x.text);
    f.run(i + 1, x.text);
  });
  db.close();
  return path;
}

function standardSessionDb(dir) {
  return makeSessionDb(join(dir, 'sessions.db'), {
    sessions: [
      { id: 's1', status: 'failed', verdict: 'fail', model: 'model-a', started_at: IN(1), duration_ms: 60_000, title: 'build lane' },
      { id: 's2', status: 'timeout', model: 'model-a', started_at: IN(2), duration_ms: 3_600_000 },
      { id: 's3', status: 'done', verdict: 'pass', model: 'model-b', started_at: IN(3), duration_ms: 90_000 },
      { id: 's4', status: 'error', model: 'model-a', started_at: IN(4), duration_ms: 120_000 },
      { id: 'old', status: 'failed', model: 'model-c', started_at: BEFORE, duration_ms: 5_000 },
    ],
    entries: [
      { session_id: 's1', ts: IN(1, 5), text: 'tool call hit a timeout after 600s waiting for the sandbox' },
      { session_id: 's2', ts: IN(2, 5), text: 'request timed out; timeout budget exhausted, retrying' },
      { session_id: 's4', ts: IN(4, 5), text: `deploy step timeout again, token ${FAKE_TOKEN} printed by mistake` },
      { session_id: 's3', ts: IN(3, 5), text: 'all checks green' },
      { session_id: 's1', ts: IN(1, 6), text: 'retry succeeded via fallback model' },
      { session_id: 'old', ts: BEFORE, text: 'ancient timeout outside the window' },
    ],
  });
}

function writeJsonl(path, rows) {
  writeFileSync(path, rows.map((r) => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n');
  return path;
}

function standardFriction(dir) {
  return writeJsonl(join(dir, 'friction.jsonl'), [
    { ts: IN(1), area: 'CI', complaint: 'The lint check is flaky and fails randomly' },
    { ts: '2026-11-28T09:00:00Z', area: 'ci', complaint: 'flaky integration tests again' },
    { ts: IN(5), area: 'Lane Runner', complaint: 'sandbox boot timed out twice' },
    { ts: '2026-11-25T09:00:00Z', area: 'lane-runner', complaint: 'lane hangs at boot until timeout' },
    { ts: IN(6), area: 'docs', complaint: 'README for setup is unclear' },
    'not json at all',
    { ts: '2026-12-02T09:00:00Z', area: 'ci', complaint: 'future entry ignored for a past date' },
  ]);
}

function standardHarness(dir) {
  return writeJsonl(join(dir, 'harness-ledger.jsonl'), [
    { schema: 'harness-ledger/v1', id: 'exp-boot-budget', date: '2026-11-27', status: 'active', critique_source: 'friction lane-runner',
      hypothesis: 'A larger boot budget stops sandbox timeout failures', mutation: 'boot budget 60s -> 180s', next_run_check: 'zero boot timeouts in 3 runs' },
    { schema: 'harness-ledger/v1', id: 'exp-old-prompt', date: '2026-11-10', status: 'active', critique_source: 'review',
      hypothesis: 'Shorter system prompt improves focus', mutation: 'trim prompt', next_run_check: 'pass rate holds' },
    { schema: 'harness-ledger/v1', id: 'exp-done', date: '2026-11-01', status: 'active', hypothesis: 'x', mutation: 'y', next_run_check: 'z' },
    { schema: 'harness-ledger/v1', id: 'exp-done', date: '2026-11-05', status: 'kept' },
    { schema: 'harness-ledger/v1', id: 'exp-future', date: '2026-12-02', status: 'active', hypothesis: 'later', mutation: 'later', next_run_check: 'later' },
  ]);
}

function standardLedgerJsonl(dir) {
  return writeJsonl(join(dir, 'ledger.jsonl'), [
    { table: 'traces', row: { capsule: `sha256:${'1'.repeat(64)}`, model: 'model-a', harness: 'agy', tags: 'lane:builder', pass: false, started_at: IN(1) } },
    { table: 'traces', row: { capsule: `sha256:${'2'.repeat(64)}`, model: 'model-a', harness: 'agy', tags: 'lane:builder', pass: false, started_at: IN(2) } },
    { table: 'traces', row: { capsule: `sha256:${'3'.repeat(64)}`, model: 'model-b', harness: 'codex', tags: 'lane:reviewer', pass: true, started_at: IN(3) } },
    { table: 'lanes', row: { capsule: `sha256:${'4'.repeat(64)}`, model: 'model-a', harness: 'agy', pass_rate: 0.25, k: 4 } },
    { table: 'entries', row: { id: 'ignored' } },
    { capsule: `sha256:${'5'.repeat(64)}`, lane: 'reviewer', model: 'model-b', harness: 'codex', pass: true, verified: false, ts: IN(4) },
    '{broken',
  ]);
}

function baseOptions(dir, extra = {}) {
  return {
    env: cleanEnv(),
    now: NOW,
    home: join(dir, 'home'),
    cwd: dir,
    date: DATE,
    sessionDb: standardSessionDb(dir),
    chimeraLedger: standardLedgerJsonl(dir),
    friction: standardFriction(dir),
    harnessLedger: standardHarness(dir),
    outDir: join(dir, 'out'),
    ...extra,
  };
}

function runCli(args, { env = cleanEnv(), cwd } = {}) {
  return spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env, cwd });
}

// ---------------------------------------------------------------------------

test('settings: flags beat CHIMERA_REFLECT_* env, env beats defaults, bad values are usage errors', () => {
  const env = { CHIMERA_REFLECT_DATE: '2026-01-02', CHIMERA_REFLECT_MAX_PROPOSALS: '7', CHIMERA_REFLECT_OUT_DIR: '~/r', CHIMERA_REFLECT_FRICTION: 'a.jsonl, ~/b.jsonl' };
  const s = resolveSettings({ maxProposals: '3' }, env, '/home/someone', '/work', NOW);
  assert.equal(s.date, '2026-01-02');
  assert.equal(s.maxProposals, 3);
  assert.equal(s.outDir, '/home/someone/r');
  assert.deepEqual(s.friction, ['/work/a.jsonl', '/home/someone/b.jsonl']);
  assert.equal(s.window.start, '2026-01-02T00:00:00.000Z');
  assert.equal(s.window.end, '2026-01-03T00:00:00.000Z');
  assert.equal(s.dryRun, false);
  assert.equal(s.dispatch, false);

  const d = resolveSettings({}, {}, '/h', '/work', NOW);
  assert.equal(d.date, '2026-12-03');
  assert.equal(d.window.end, new Date(NOW).toISOString(), 'a run for today ends its window at now');
  assert.equal(d.outDir, '/work/reflections');
  assert.equal(d.maxProposals, DEFAULTS.maxProposals);
  assert.equal(d.ftsQueries.length, 9);

  for (const bad of [{ date: '2026-02-30' }, { date: 'yesterday' }, { maxProposals: '0' }, { windowHours: '-1' }, { dispatch: true }, { sqliteDriver: 'odbc' }]) {
    assert.throws(() => resolveSettings(bad, {}, '/h', '/w', NOW), { name: 'Error' }, JSON.stringify(bad));
  }
});

test('ftsPhrase quotes every term so FTS5 operators lose their meaning', () => {
  assert.equal(ftsPhrase('timeout'), '"timeout"*');
  assert.equal(ftsPhrase('a" OR "b'), '"a"" OR ""b"*');
  assert.equal(ftsPhrase('NEAR('), '"NEAR("');
  assert.equal(ftsPhrase('***'), null);
  assert.equal(ftsPhrase('  '), null);
});

test('FTS5 mining finds recurring timeout snippets inside the window and redacts secrets', (t) => {
  const dir = sandbox(t, 'fts');
  const res = mineSessionArchive(standardSessionDb(dir), { window: window(), ftsQueries: ['timeout', 'retry', 'leak'] });
  assert.equal(res.available, true);
  assert.equal(res.scope, 'window');
  assert.equal(res.metrics.total, 4);
  assert.equal(res.metrics.failing, 3);
  assert.equal(res.metrics.failure_rate, 0.75);
  assert.deepEqual(res.metrics.by_model[0], { key: 'model-a', count: 3 });
  assert.equal(res.metrics.slow_sessions[0].id, 's2');
  const timeout = res.fts_hits.find((h) => h.term === 'timeout');
  assert.equal(timeout.hits, 3, 'prefix match covers timeout and "timed out" is not counted twice; the old entry is outside the window');
  assert.equal(timeout.sessions, 3);
  assert.equal(timeout.samples.length, 3);
  assert.ok(timeout.samples.every((s) => s.snippet.includes('[timeout]')), JSON.stringify(timeout.samples));
  const all = JSON.stringify(res);
  assert.ok(!all.includes(FAKE_TOKEN), 'secret-like token must be redacted');
  assert.match(all, /\[redacted-token\]/);
  assert.equal(res.fts_hits.find((h) => h.term === 'leak').hits, 0);
});

test('FTS5 mining treats special characters and injection attempts as plain text', (t) => {
  const dir = sandbox(t, 'fts-special');
  const db = standardSessionDb(dir);
  const nasty = ['"', 'timeout" OR "x', "'; DROP TABLE sessions; --", 'NEAR(timeout retry)', 'text:timeout', '^timeout', '*', 'a AND', '(', 'x"y*', 'NOT'];
  const res = mineSessionArchive(db, { window: window(), ftsQueries: nasty });
  assert.equal(res.available, true);
  const failures = res.warnings.filter((w) => /failed/.test(w));
  assert.deepEqual(failures, [], 'no FTS5 syntax error for any term');
  assert.ok(res.warnings.some((w) => /nothing searchable/.test(w)), 'pure punctuation is skipped with a warning');
  const check = new DatabaseSync(db, { readOnly: true });
  assert.equal(check.prepare('SELECT count(*) AS n FROM sessions').get().n, 5, 'sessions table intact');
  check.close();
  const near = res.fts_hits.find((h) => h.term === 'NEAR(timeout retry)');
  assert.equal(near.hits, 0, 'NEAR is a literal phrase, not an operator');
});

test('session mining falls back to an all-time summary when the window is empty', (t) => {
  const dir = sandbox(t, 'fallback');
  const res = mineSessionArchive(standardSessionDb(dir), { window: window('2026-10-01'), ftsQueries: ['timeout'] });
  assert.equal(res.scope, 'all-time-fallback');
  assert.equal(res.metrics.total, 5);
  assert.equal(res.fts_hits[0].hits, 4);
});

test('sqlite3 CLI driver gives the same session summary as node:sqlite', (t) => {
  const probe = spawnSync('sqlite3', ['-version']);
  if (probe.error || probe.status !== 0) {
    t.skip('sqlite3 CLI not installed');
    return;
  }
  const dir = sandbox(t, 'cli');
  const db = standardSessionDb(dir);
  const opts = { window: window(), ftsQueries: ['timeout', "it's \"quoted\"", 'retry'] };
  const viaNode = mineSessionArchive(db, { ...opts, driver: 'node' });
  const viaCli = mineSessionArchive(db, { ...opts, driver: 'cli' });
  assert.equal(viaCli.driver, 'cli');
  assert.deepEqual({ ...viaCli, driver: 'node' }, viaNode);
});

test('missing or wrong session sources degrade to warnings', (t) => {
  const dir = sandbox(t, 'missing');
  const w = window();
  assert.match(mineSessionArchive(join(dir, 'nope.db'), { window: w }).warnings[0], /not found/);
  writeFileSync(join(dir, 'text.db'), 'hello');
  assert.match(mineSessionArchive(join(dir, 'text.db'), { window: w }).warnings[0], /not a SQLite/);
  const bare = new DatabaseSync(join(dir, 'bare.db'));
  bare.exec('CREATE TABLE other(x)');
  bare.close();
  const r = mineSessionArchive(join(dir, 'bare.db'), { window: w });
  assert.equal(r.available, false);
  assert.ok(r.warnings.some((x) => /no sessions table/.test(x)));
});

test('friction clusters by area and theme; recurring clusters graduate into p1 proposals', (t) => {
  const dir = sandbox(t, 'friction');
  const other = writeJsonl(join(dir, 'more.jsonl'), [{ ts: IN(7), area: 'docs', complaint: 'confusing docs for profiles' }]);
  const f = mineFriction([standardFriction(dir), other, join(dir, 'absent.jsonl')], { window: window() });
  assert.equal(f.available, true);
  assert.equal(f.malformed, 1);
  assert.equal(f.entries, 6, 'the future-dated entry is excluded');
  assert.ok(f.warnings.some((w) => /not found/.test(w)));
  const keys = Object.fromEntries(f.clusters.map((c) => [c.key, c]));
  assert.equal(keys['ci::flaky'].count, 2);
  assert.equal(keys['ci::flaky'].in_window, 1);
  assert.equal(keys['lane-runner::timeout'].count, 2);
  assert.equal(keys['docs::docs'].count, 2);
  assert.ok(Object.values(keys).every((c) => c.recurring === c.count >= 2));

  const report = synthesizeReflection({ date: DATE, window: window(), friction: f, maxProposals: 10 });
  const fromFriction = report.proposals.filter((p) => p.source === 'friction');
  assert.equal(fromFriction.length, 3);
  assert.ok(fromFriction.every((p) => p.severity === 'p1'));
  const byTarget = Object.fromEntries(fromFriction.map((p) => [p.target, p]));
  assert.equal(byTarget.ci.category, 'check');
  assert.equal(byTarget['lane-runner'].category, 'harness');
  assert.equal(byTarget.docs.category, 'skill');
  for (const p of fromFriction) {
    assert.match(p.id, PROPOSAL_ID_PATTERN);
    assert.equal(p.id, proposalId(p.category, p.title));
    assert.equal(p.id, createHash('sha256').update(`${p.category}\n${p.title}`).digest('hex').slice(0, 16));
    assert.ok(p.next_action.length > 20);
  }
});

test('frictionTheme is stable for paraphrases', () => {
  assert.equal(frictionTheme('Sandbox timed out'), 'timeout');
  assert.equal(frictionTheme('the run HANGS forever'), 'timeout');
  assert.equal(frictionTheme('widget gadget sprocket thing'), frictionTheme('sprocket gadget widget'));
});

test('active harness experiments are audited and surface as review checks', (t) => {
  const dir = sandbox(t, 'harness');
  const h = mineHarnessLedger(standardHarness(dir), { date: DATE, window: window() });
  assert.equal(h.available, true);
  assert.deepEqual(h.active.map((e) => e.id), ['exp-old-prompt', 'exp-boot-budget'], 'latest status wins; future records ignored');
  assert.equal(h.active.find((e) => e.id === 'exp-boot-budget').days_active, 3);
  assert.deepEqual(h.by_status, [{ key: 'active', count: 2 }, { key: 'kept', count: 1 }]);

  const f = mineFriction(standardFriction(dir), { window: window() });
  const report = synthesizeReflection({ date: DATE, window: window(), friction: f, harness: h, maxProposals: 10 });
  const exp = Object.fromEntries(report.active_experiments.map((e) => [e.id, e]));
  assert.equal(exp['exp-boot-budget'].review.verdict, 'contradicted', 'boot timeouts persist in the window');
  assert.deepEqual(exp['exp-boot-budget'].review.evidence, ['lane-runner::timeout']);
  assert.equal(exp['exp-boot-budget'].next_run_check, 'zero boot timeouts in 3 runs');
  assert.equal(exp['exp-old-prompt'].review.verdict, 'overdue');
  const titles = report.proposals.map((p) => p.title);
  assert.ok(titles.includes('Revert or revise harness experiment exp-boot-budget'));
  assert.ok(titles.includes('Conclude harness experiment exp-old-prompt'));
  assert.ok(report.lessons.some((l) => l.source === 'harness-ledger' && /exp-boot-budget/.test(l.text)));
});

test('Chimera ledger: JSONL dump, SQLite ledger, and chimera ledger dump all mine pass rates', (t) => {
  const dir = sandbox(t, 'ledger');
  const w = window();
  const jsonl = mineChimeraLedger(standardLedgerJsonl(dir), { window: w });
  assert.equal(jsonl.kind, 'jsonl');
  assert.deepEqual(jsonl.metrics.capsules, { total: 4, verified: 1, failed: 3, verification_failed: 1, pass_rate: 0.25 });
  assert.deepEqual(jsonl.metrics.by_lane.find((g) => g.key === 'builder'), { key: 'builder', runs: 2, passed: 0, failed: 2, pass_rate: 0 });
  assert.equal(jsonl.metrics.malformed, 1);
  assert.equal(jsonl.metrics.bench[0].mean_pass_rate, 0.25);

  const dbPath = join(dir, 'ledger.db');
  const db = new DatabaseSync(dbPath);
  db.exec(`CREATE TABLE traces(capsule TEXT PRIMARY KEY, repo TEXT, model TEXT, harness TEXT, runner TEXT, tags TEXT, pass INTEGER, started_at TEXT);
           CREATE TABLE lanes(capsule TEXT PRIMARY KEY, bench TEXT, cell TEXT, k INTEGER, model TEXT, harness TEXT, pass_rate REAL);`);
  const ins = db.prepare('INSERT INTO traces VALUES (?,?,?,?,?,?,?,?)');
  ins.run('c1', 'acme/example', 'model-a', 'agy', 'local', 'lane:builder', 0, IN(1));
  ins.run('c2', 'acme/example', 'model-a', 'agy', 'local', 'lane:builder', 0, IN(2));
  ins.run('c3', 'acme/example', 'model-b', 'codex', 'local', 'lane:reviewer', 1, IN(3));
  db.close();
  const sq = mineChimeraLedger(dbPath, { window: w });
  assert.equal(sq.kind, 'sqlite');
  assert.equal(sq.metrics.capsules.total, 3);
  assert.equal(sq.metrics.capsules.verified, 1);

  const stub = join(dir, 'stub-chimera');
  const argLog = join(dir, 'args.json');
  writeFileSync(stub, `#!/bin/sh\nprintf '%s\\n' "$@" > ${JSON.stringify(argLog)}\ncat ${JSON.stringify(join(dir, 'ledger.jsonl'))}\n`);
  chmodSync(stub, 0o755);
  const viaBin = mineChimeraLedger(null, { window: w, profile: 'default', chimeraBin: stub, config: '/etc/x.yaml' });
  assert.equal(viaBin.kind, 'chimera-bin');
  assert.equal(viaBin.metrics.capsules.total, 4);
  assert.deepEqual(readFileSync(argLog, 'utf8').trim().split('\n'), ['--config', '/etc/x.yaml', '--profile', 'default', 'ledger', 'dump']);

  const broken = mineChimeraLedger(null, { window: w, profile: 'default', chimeraBin: join(dir, 'missing-bin') });
  assert.equal(broken.available, false);
  assert.match(broken.warnings[0], /ledger dump failed/);

  const report = synthesizeReflection({ date: DATE, window: w, ledger: jsonl, maxProposals: 10 });
  const titles = report.proposals.map((p) => p.title);
  assert.ok(titles.includes('Restore pass rate for lane builder'));
  assert.ok(titles.includes('Restore pass rate for harness agy'));
});

test('runDailyReflection writes reflection.json, reflection.md, and proposals.json deterministically', (t) => {
  const dir = sandbox(t, 'artifacts');
  const opts = baseOptions(dir);
  const first = runDailyReflection(opts);
  assert.equal(first.exitCode, 0, JSON.stringify(first.output.errors));
  const dayDir = join(dir, 'out', DATE);
  assert.deepEqual(readdirSync(dayDir).sort(), ['proposals.json', 'reflection.json', 'reflection.md']);
  assert.equal(statSync(join(dayDir, 'reflection.json')).mode & 0o777, 0o600);

  const report = JSON.parse(readFileSync(join(dayDir, 'reflection.json'), 'utf8'));
  for (const key of ['date', 'window', 'sources', 'metrics', 'fts_hits', 'friction_clusters', 'active_experiments', 'lessons', 'proposals']) {
    assert.ok(key in report, `reflection.json has ${key}`);
  }
  assert.equal(report.schema, 'chimera.reflect/v1');
  assert.equal(report.sources.length, 4);
  assert.ok(report.sources.every((s) => s.available));
  assert.ok(report.proposals.length <= 5);
  assert.ok(report.proposals_total > report.proposals.length, 'max-proposals bounds the list');
  const sev = report.proposals.map((p) => p.severity);
  assert.deepEqual(sev, [...sev].sort(), 'p1 before p2 before p3');

  const proposals = JSON.parse(readFileSync(join(dayDir, 'proposals.json'), 'utf8'));
  assert.equal(proposals.schema, 'chimera.reflect.proposals/v1');
  assert.deepEqual(proposals.proposals, report.proposals);

  const md = readFileSync(join(dayDir, 'reflection.md'), 'utf8');
  assert.match(md, /^# Daily reflection — 2026-11-30\n/);
  for (const heading of ['## In brief', '## Proposals', '## Sessions', '## Failure language', '## Chimera ledger', '## Friction', '## Harness experiments under review', '## Sources']) {
    assert.ok(md.includes(heading), heading);
  }
  for (const text of [md, JSON.stringify(report)]) assert.ok(!text.includes(FAKE_TOKEN));

  const before = readdirSync(dayDir).map((f) => readFileSync(join(dayDir, f), 'utf8'));
  assert.equal(runDailyReflection(opts).exitCode, 0);
  const after = readdirSync(dayDir).map((f) => readFileSync(join(dayDir, f), 'utf8'));
  assert.deepEqual(after, before, 're-running the same day rewrites identical bytes');
});

test('--queue-file appends actionable proposals once and is idempotent across reruns', (t) => {
  const dir = sandbox(t, 'queue');
  const queueFile = join(dir, 'state', 'queue.jsonl');
  const opts = baseOptions(dir, { queueFile, maxProposals: '10' });
  const first = runDailyReflection(opts);
  assert.equal(first.exitCode, 0);
  const lines1 = readFileSync(queueFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(lines1.length > 0);
  assert.ok(lines1.every((r) => r.status === 'pending' && ['p1', 'p2'].includes(r.severity) && r.date === DATE));
  assert.equal(new Set(lines1.map((r) => r.id)).size, lines1.length);
  assert.deepEqual(first.output.queue.appended, lines1.map((r) => r.id));
  assert.equal(statSync(queueFile).mode & 0o777, 0o600);

  const second = runDailyReflection(opts);
  assert.equal(second.exitCode, 0);
  assert.deepEqual(second.output.queue.appended, []);
  assert.equal(second.output.queue.skipped.length, lines1.length);
  assert.equal(readFileSync(queueFile, 'utf8').trim().split('\n').length, lines1.length);

  // A proposal closed earlier is re-queued only when it recurs on a later date.
  const closedId = lines1[0].id;
  writeFileSync(queueFile, readFileSync(queueFile, 'utf8') + JSON.stringify({ id: closedId, status: 'done', date: DATE }) + '\n');
  assert.deepEqual(runDailyReflection(opts).output.queue.appended, []);
  const later = runDailyReflection({ ...opts, date: '2026-12-01', windowHours: '96' });
  assert.ok(later.output.queue.appended.includes(closedId));
  assert.equal(later.output.queue.appended.length, 1);

  // Direct API, plus fail-closed behaviour on a corrupt or symlinked queue.
  const direct = join(dir, 'direct.jsonl');
  const p = { id: proposalId('check', 'X'), category: 'check', severity: 'p1', title: 'X', target: 't', next_action: 'n', evidence_count: 1 };
  const low = { ...p, id: proposalId('check', 'Y'), title: 'Y', severity: 'p3' };
  assert.deepEqual(queueProposals(direct, [p, low], { date: DATE }).appended, [p.id]);
  assert.deepEqual(queueProposals(direct, [p, low], { date: DATE }).appended, []);
  writeFileSync(direct, '{"id":"x"}\n{oops\n');
  assert.throws(() => queueProposals(direct, [p], { date: DATE }), /malformed/);
  const link = join(dir, 'link.jsonl');
  symlinkSync(join(dir, 'direct.jsonl'), link);
  assert.throws(() => queueProposals(link, [p], { date: DATE }), /symlink/);
  const bad = runDailyReflection({ ...opts, queueFile: direct });
  assert.equal(bad.exitCode, 1);
  assert.ok(bad.output.errors.some((e) => /queue not updated/.test(e)));
});

test('missing optional sources degrade gracefully; nothing configured still succeeds', (t) => {
  const dir = sandbox(t, 'degrade');
  const res = runDailyReflection({
    env: cleanEnv(),
    now: NOW,
    cwd: dir,
    date: DATE,
    sessionDb: join(dir, 'nope.db'),
    chimeraLedger: join(dir, 'nope.jsonl'),
    friction: join(dir, 'nope-friction.jsonl'),
    harnessLedger: join(dir, 'nope-harness.jsonl'),
    outDir: join(dir, 'out'),
  });
  assert.equal(res.exitCode, 0);
  assert.equal(res.output.ok, true);
  assert.equal(res.output.warnings.length, 4);
  assert.deepEqual(res.output.proposals, []);
  assert.equal(res.output.lessons[0].text, 'No signals in any source for this window.');
  assert.ok(existsSync(join(dir, 'out', DATE, 'reflection.md')));

  const none = runDailyReflection({ env: cleanEnv(), now: NOW, cwd: dir, date: DATE, outDir: join(dir, 'out2') });
  assert.equal(none.exitCode, 0);
});

test('an unusable --out-dir fails closed', (t) => {
  const dir = sandbox(t, 'outdir');
  const file = join(dir, 'a-file');
  writeFileSync(file, 'x');
  const res = runDailyReflection(baseOptions(dir, { outDir: file }));
  assert.equal(res.exitCode, 1);
  assert.match(res.output.error, /not a directory/);
  const nested = runDailyReflection(baseOptions(dir, { outDir: join(file, 'below') }));
  assert.equal(nested.exitCode, 1);
  assert.match(nested.output.error, /out-dir unusable/);
  const unwritable = join(dir, 'ro');
  mkdirSync(unwritable, { mode: 0o500 });
  if (process.getuid?.() !== 0) {
    const denied = runDailyReflection(baseOptions(dir, { outDir: unwritable }));
    assert.equal(denied.exitCode, 1);
    assert.ok(denied.output.errors.some((e) => /artifacts not written/.test(e)));
  }
  const cli = runCli(['--date', DATE, '--out-dir', file]);
  assert.equal(cli.status, 1);
  assert.match(cli.stderr, /not a directory/);
});

test('--dispatch runs the command once per newly queued proposal with the proposal in env and stdin', (t) => {
  const dir = sandbox(t, 'dispatch');
  const log = join(dir, 'dispatch.log');
  const cmd = `printf '%s %s\\n' "$CHIMERA_REFLECT_PROPOSAL_ID" "$CHIMERA_REFLECT_PROPOSAL_SEVERITY" >> ${JSON.stringify(log)}; cat >> ${JSON.stringify(log + '.stdin')}`;
  const opts = baseOptions(dir, { queueFile: join(dir, 'q.jsonl'), dispatch: true, dispatchCmd: cmd, maxProposals: '3' });
  const res = runDailyReflection(opts);
  assert.equal(res.exitCode, 0, JSON.stringify(res.output.errors));
  assert.equal(res.output.dispatch.ran, true);
  const calls = readFileSync(log, 'utf8').trim().split('\n');
  assert.equal(calls.length, res.output.queue.appended.length);
  assert.ok(calls.length >= 1 && calls.length <= 3, 'bounded by --max-proposals');
  assert.deepEqual(calls.map((c) => c.split(' ')[0]), res.output.queue.appended);
  const stdin = readFileSync(log + '.stdin', 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(stdin[0].date, DATE);
  assert.ok(existsSync(join(dir, 'out', DATE, 'dispatch.json')));

  const again = runDailyReflection(opts);
  assert.equal(again.exitCode, 0);
  assert.equal(again.output.dispatch.ran, false);
  assert.equal(again.output.dispatch.reason, 'nothing new to dispatch');
  assert.equal(readFileSync(log, 'utf8').trim().split('\n').length, calls.length, 'reruns never re-dispatch');
});

test('a broken --dispatch-cmd fails closed and stops after the first failure', (t) => {
  const dir = sandbox(t, 'dispatch-bad');
  const log = join(dir, 'calls.log');
  const res = runDailyReflection(baseOptions(dir, { dispatch: true, dispatchCmd: `echo x >> ${JSON.stringify(log)}; exit 3`, maxProposals: '4' }));
  assert.equal(res.exitCode, 1);
  assert.equal(res.output.ok, false);
  assert.ok(res.output.errors.includes('dispatch failed'));
  assert.equal(res.output.dispatch.results[0].error, 'exit 3');
  assert.ok(res.output.dispatch.results.slice(1).every((r) => r.skipped));
  assert.equal(readFileSync(log, 'utf8').trim().split('\n').length, 1);
  assert.ok(existsSync(join(dir, 'out', DATE, 'reflection.json')), 'artifacts are durable before dispatch');

  const missing = runDailyReflection(baseOptions(dir, { dispatch: true, dispatchCmd: '/nonexistent/dispatcher' }));
  assert.equal(missing.exitCode, 1);
  assert.equal(runDailyReflection(baseOptions(dir, { dispatch: true })).exitCode, 2, '--dispatch without a command is a usage error');
});

test('CLI --dry-run --json: full mining, deterministic JSON, nothing written, nothing dispatched', (t) => {
  const dir = sandbox(t, 'cli');
  const o = baseOptions(dir);
  const log = join(dir, 'never.log');
  const args = [
    '--dry-run', '--json', '--date', DATE,
    '--session-db', o.sessionDb, '--chimera-ledger', o.chimeraLedger, '--friction', o.friction,
    '--harness-ledger', o.harnessLedger, '--out-dir', o.outDir, '--queue-file', join(dir, 'q.jsonl'),
    '--dispatch', '--dispatch-cmd', `touch ${JSON.stringify(log)}`,
  ];
  const a = runCli(args);
  assert.equal(a.status, 0, a.stderr);
  const out = JSON.parse(a.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.dry_run, true);
  assert.equal(out.schema, 'chimera.reflect/v1');
  assert.equal(out.date, DATE);
  assert.deepEqual(out.window, { start: '2026-11-30T00:00:00.000Z', end: '2026-12-01T00:00:00.000Z', hours: 24 });
  assert.equal(out.artifacts.written, false);
  assert.equal(out.dispatch.ran, false);
  assert.equal(out.dispatch.reason, 'dry-run');
  assert.ok(out.queue.would_consider.length > 0);
  assert.ok(out.proposals.length > 0 && out.lessons.length > 0);
  assert.ok(out.fts_hits.length > 0 && out.friction_clusters.length > 0 && out.active_experiments.length > 0);
  assert.ok(!existsSync(o.outDir), 'dry-run writes no artifacts');
  assert.ok(!existsSync(join(dir, 'q.jsonl')), 'dry-run queues nothing');
  assert.ok(!existsSync(log), 'dry-run dispatches nothing');
  const b = runCli(args);
  assert.equal(b.stdout, a.stdout, 'byte-identical JSON on rerun');

  const viaEnv = runCli(['--json'], {
    env: cleanEnv({ CHIMERA_REFLECT_DRY_RUN: '1', CHIMERA_REFLECT_DATE: DATE, CHIMERA_REFLECT_FRICTION: o.friction, CHIMERA_REFLECT_OUT_DIR: o.outDir }),
    cwd: dir,
  });
  assert.equal(viaEnv.status, 0, viaEnv.stderr);
  assert.equal(JSON.parse(viaEnv.stdout).dry_run, true);

  const human = runCli(['--dry-run', '--date', DATE, '--friction', o.friction, '--out-dir', o.outDir]);
  assert.equal(human.status, 0);
  assert.match(human.stdout, /^chimera-reflect 2026-11-30 {2}window .*\(dry-run\)/);
  assert.match(human.stdout, /\[p1\] /);

  assert.equal(runCli(['--bogus']).status, 2);
  assert.equal(runCli(['--date', 'nope']).status, 2);
  assert.equal(runCli(['--help']).status, 0);
});

test('main() writes JSON to the given stream', (t) => {
  const dir = sandbox(t, 'main');
  let text = '';
  const code = main(['--json', '--dry-run', '--date', DATE, '--out-dir', join(dir, 'o')], {
    stdout: { write: (s) => { text += s; } },
    stderr: { write: () => {} },
    env: cleanEnv(),
    now: NOW,
  });
  assert.equal(code, 0);
  assert.equal(JSON.parse(text).date, DATE);
});

test('redact masks common secret shapes and personal paths', () => {
  const input = `key ${FAKE_TOKEN} ghp_${'x'.repeat(36)} AKIA${'A'.repeat(16)} Bearer abcdefghijkl password=hunter22 someone@example.com /home/someone/x`;
  const out = redact(input);
  for (const leaked of [FAKE_TOKEN, 'ghp_', 'AKIA', 'abcdefghijkl', 'hunter22', 'someone@example.com', '/home/someone']) {
    assert.ok(!out.includes(leaked), `${leaked} in ${out}`);
  }
});

// ---------------------------------------------------------------------------
// systemd units

test('service and timer units have the documented shape', () => {
  const service = readFileSync(servicePath, 'utf8');
  const timer = readFileSync(timerPath, 'utf8');
  assert.match(service, /^Type=oneshot$/m);
  assert.match(service, /^EnvironmentFile=-?%h\/\.config\/chimera\/reflect\.env$/m);
  assert.match(service, /^ExecStart=.*%h\/\.local\/bin\/chimera-reflect\b/m);
  assert.doesNotMatch(service, /--dispatch\b/, 'the unit never dispatches unless the operator opts in via env');
  assert.match(timer, /^OnCalendar=\*-\*-\* 08:30:00 UTC$/m);
  assert.match(timer, /^Persistent=true$/m);
  assert.match(timer, /^RandomizedDelaySec=120$/m);
  assert.match(timer, /^WantedBy=timers.target$/m);
  const example = readFileSync(envExamplePath, 'utf8');
  for (const line of example.split('\n').filter((l) => /^[A-Z]/.test(l))) {
    assert.match(line, /^CHIMERA_REFLECT_[A-Z_]+=/, line);
  }
});

const MANAGER_UNAVAILABLE =
  /Failed to (initialize manager|lookup RuntimeDirectory|bind private socket|connect to (bus|user manager))|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS/;

function systemdVerify(paths) {
  const attempts = [];
  for (const scope of [['--user'], []]) {
    const proc = spawnSync('systemd-analyze', [...scope, 'verify', '--man=no', ...paths], {
      encoding: 'utf8',
      env: { ...process.env, SYSTEMD_LOG_COLOR: '0' },
    });
    if (proc.error) throw proc.error;
    const lines = `${proc.stdout}${proc.stderr}`.split('\n').map((l) => l.trim()).filter(Boolean);
    attempts.push({ scope: scope[0] ?? '--system', status: proc.status, lines });
    if (scope.length && lines.some((l) => MANAGER_UNAVAILABLE.test(l))) continue;
    return { scope: scope[0] ?? '--system', status: proc.status, diagnostics: lines, attempts };
  }
  return { scope: 'none', status: 1, diagnostics: ['no systemd-analyze scope usable'], attempts };
}

function hasSystemdAnalyze() {
  return !spawnSync('systemd-analyze', ['--version'], { encoding: 'utf8' }).error;
}

test('systemd-analyze verifies the service and timer with no diagnostics', (t) => {
  if (!hasSystemdAnalyze()) {
    t.skip('systemd-analyze not installed (non-systemd host)');
    return;
  }
  const calendar = spawnSync('systemd-analyze', ['calendar', '*-*-* 08:30:00 UTC'], { encoding: 'utf8' });
  assert.equal(calendar.status, 0, calendar.stderr);
  assert.match(calendar.stdout, /Normalized form: \*-\*-\* 08:30:00 UTC/);
  const result = systemdVerify([servicePath, timerPath]);
  assert.equal(result.status, 0, JSON.stringify(result.attempts));
  assert.deepEqual(result.diagnostics, [], `systemd-analyze ${result.scope} verify reported problems`);
});

test('systemd-analyze verification is not vacuous: a malformed unit is reported', (t) => {
  if (!hasSystemdAnalyze()) {
    t.skip('systemd-analyze not installed (non-systemd host)');
    return;
  }
  const dir = sandbox(t, 'systemd-bad');
  mkdirSync(dir, { recursive: true });
  const bad = join(dir, 'chimera-reflect.service');
  writeFileSync(bad, readFileSync(servicePath, 'utf8').replace('Type=oneshot', 'Type=oneshot\nNotAKey=1'));
  const result = systemdVerify([bad]);
  assert.ok(result.diagnostics.some((l) => /NotAKey/.test(l)), JSON.stringify(result.attempts));
});
