// Run: node --test contrib/mirari/chimera-mirari-reconcile.test.mjs
// With real mirari binary: MIRARI_BIN=/path/to/mirari node --test contrib/mirari/chimera-mirari-reconcile.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CAPSULE_PATTERN,
  DEFAULTS,
  INTENT_PATTERN,
  buildChimeraArgs,
  buildPromiseBrief,
  computeFolioIntent,
  parseWorklist,
  resolveSettings,
  runMirariReconcile,
} from './chimera-mirari-reconcile.mjs';

const bridgeScript = fileURLToPath(new URL('./chimera-mirari-reconcile.mjs', import.meta.url));
const VALID_CAPSULE = `sha256:${'1a2b3c4d'.repeat(8)}`;
const VALID_INTENT = `folio:${'9f8e7d6c'.repeat(8)}`;
const MIRARI_BIN = process.env.MIRARI_BIN || '';

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith('CHIMERA_MIRARI_')) delete env[key];
  }
  return { ...env, ...extra };
}

function sandbox(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), `mirari-bridge-${prefix}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const workdir = join(dir, 'repo');
  mkdirSync(workdir, { recursive: true });
  return {
    dir,
    home: join(dir, 'home'),
    workdir,
    configPath: join(dir, 'chimera.yaml'),
    mirariLog: join(dir, 'mirari-calls.jsonl'),
    chimeraLog: join(dir, 'chimera-calls.jsonl'),
  };
}

function writeStubMirari(box, responses) {
  const bin = join(box.dir, 'stub-mirari');
  const script = `#!/usr/bin/env node
import { appendFileSync } from 'node:fs';
const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(box.mirariLog)}, JSON.stringify(args) + '\\n');
const cmd = args[0];
const responses = ${JSON.stringify(responses)};
const spec = responses[cmd];
if (!spec) {
  process.stderr.write('unexpected mirari subcommand: ' + cmd + '\\n');
  process.exit(2);
}
if (spec.stderr) process.stderr.write(spec.stderr);
if (spec.rawStdout !== undefined) {
  process.stdout.write(spec.rawStdout);
} else if (spec.json !== undefined) {
  process.stdout.write(JSON.stringify(spec.json) + '\\n');
}
process.exit(spec.exitCode ?? 0);
`;
  writeFileSync(bin, script, { mode: 0o755 });
  return bin;
}

function writeStubChimera(box, outcomes) {
  const bin = join(box.dir, 'stub-chimera');
  const list = Array.isArray(outcomes) ? outcomes : [outcomes];
  const counterFile = join(box.dir, 'chimera-count.txt');
  const script = `#!/usr/bin/env node
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(box.chimeraLog)}, JSON.stringify(args) + '\\n');
const count = existsSync(${JSON.stringify(counterFile)})
  ? Number.parseInt(readFileSync(${JSON.stringify(counterFile)}, 'utf8'), 10)
  : 0;
writeFileSync(${JSON.stringify(counterFile)}, String(count + 1));
const outcomes = ${JSON.stringify(list)};
const spec = outcomes[Math.min(count, outcomes.length - 1)];
if (spec.stderr) process.stderr.write(spec.stderr);
if (spec.rawStdout !== undefined) {
  process.stdout.write(spec.rawStdout);
} else if (spec.json !== undefined) {
  process.stdout.write(JSON.stringify(spec.json) + '\\n');
}
process.exit(spec.exitCode ?? 0);
`;
  writeFileSync(bin, script, { mode: 0o755 });
  return bin;
}

function readJsonLines(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8')
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function runCli(box, args, env = {}) {
  return spawnSync(process.execPath, [bridgeScript, ...args], {
    encoding: 'utf8',
    env: cleanEnv({ HOME: box.home, ...env }),
  });
}

// --- pure unit tests ---------------------------------------------------------------

test('bridge script is executable (0755)', () => {
  const mode = statSync(bridgeScript).mode & 0o777;
  assert.equal(mode, 0o755);
});

test('resolveSettings enforces flag > env > default precedence and expands ~/', () => {
  const home = '/home/tester';
  const cwd = '/workspace/default-cwd';
  const env = cleanEnv({
    CHIMERA_MIRARI_WORKDIR: '~/repos/from-env',
    CHIMERA_MIRARI_BASE: 'origin/main',
    CHIMERA_MIRARI_PROFILE: 'staging',
    CHIMERA_MIRARI_LANE: 'env-lane',
    CHIMERA_MIRARI_REPO: 'acme/from-env',
    CHIMERA_MIRARI_CONFIG: '~/cfg/env.yaml',
    CHIMERA_MIRARI_BIN: '~/bin/mirari-env',
    CHIMERA_MIRARI_CHIMERA_BIN: '~/bin/chimera-env',
    CHIMERA_MIRARI_MAX_PROMISES: '8',
  });

  const fromEnv = resolveSettings({}, env, home, cwd);
  assert.equal(fromEnv.workdir, '/home/tester/repos/from-env');
  assert.equal(fromEnv.base, 'origin/main');
  assert.equal(fromEnv.profile, 'staging');
  assert.equal(fromEnv.lane, 'env-lane');
  assert.equal(fromEnv.repo, 'acme/from-env');
  assert.equal(fromEnv.config, '/home/tester/cfg/env.yaml');
  assert.equal(fromEnv.mirariBin, '/home/tester/bin/mirari-env');
  assert.equal(fromEnv.chimeraBin, '/home/tester/bin/chimera-env');
  assert.equal(fromEnv.maxPromises, 8);

  const fromFlags = resolveSettings(
    {
      workdir: '/opt/override',
      base: 'HEAD~2',
      profile: 'prod',
      lane: 'flag-lane',
      repo: 'acme/from-flag',
      config: '/etc/chimera.yaml',
      mirariBin: '/usr/local/bin/mirari',
      chimeraBin: '/usr/local/bin/chimera',
      maxPromises: '3',
      dryRun: true,
    },
    env,
    home,
    cwd,
  );
  assert.equal(fromFlags.workdir, '/opt/override');
  assert.equal(fromFlags.base, 'HEAD~2');
  assert.equal(fromFlags.profile, 'prod');
  assert.equal(fromFlags.lane, 'flag-lane');
  assert.equal(fromFlags.repo, 'acme/from-flag');
  assert.equal(fromFlags.config, '/etc/chimera.yaml');
  assert.equal(fromFlags.mirariBin, '/usr/local/bin/mirari');
  assert.equal(fromFlags.chimeraBin, '/usr/local/bin/chimera');
  assert.equal(fromFlags.maxPromises, 3);
  assert.equal(fromFlags.dryRun, true);

  const defaults = resolveSettings({}, cleanEnv(), home, cwd);
  assert.equal(defaults.workdir, cwd);
  assert.equal(defaults.base, null);
  assert.equal(defaults.profile, DEFAULTS.profile);
  assert.equal(defaults.lane, DEFAULTS.lane);
  assert.equal(defaults.repo, DEFAULTS.repo);
  assert.equal(defaults.config, '/home/tester/.config/chimera/chimera.yaml');
  assert.equal(defaults.mirariBin, 'mirari');
  assert.equal(defaults.chimeraBin, 'chimera');
  assert.equal(defaults.maxPromises, 5);
});

test('resolveSettings rejects invalid --max-promises and flag-like --base', () => {
  assert.throws(() => resolveSettings({ maxPromises: '0' }, cleanEnv()), /positive integer/);
  assert.throws(() => resolveSettings({ maxPromises: '-2' }, cleanEnv()), /positive integer/);
  assert.throws(() => resolveSettings({ maxPromises: 'abc' }, cleanEnv()), /positive integer/);
  assert.throws(() => resolveSettings({ base: '--json' }, cleanEnv()), /git revision/);
});

test('buildChimeraArgs constructs exact chimera lane invocation', () => {
  const args = buildChimeraArgs('/etc/chimera/chimera.yaml', {
    profile: 'default',
    lane: 'default-builder',
    intent: VALID_INTENT,
    repo: 'acme/example',
    brief: 'Reconcile stories/login',
  });
  assert.deepEqual(args, [
    '--config', '/etc/chimera/chimera.yaml',
    '--profile', 'default',
    'lane',
    '--lane', 'default-builder',
    '--intent', VALID_INTENT,
    '--repo', 'acme/example',
    '--brief', 'Reconcile stories/login',
    '--json',
  ]);
});

test('parseWorklist combines status, diff, and gallery deterministically', () => {
  const diffDoc = {
    schema: 'mirari.diff/v1',
    base: '1111111111111111111111111111111111111111',
    commit: '2222222222222222222222222222222222222222',
    tree: '3333333333333333333333333333333333333333',
    dirty: false,
    changes: [
      { id: 'stories/already-proved', title: 'Already proved', change: 'added' },
      { id: 'stories/deleted-promise', title: 'Removed', change: 'removed' },
      { id: 'stories/reworded', title: 'Reworded story', change: 'modified', fields: ['prose'] },
      { id: 'stories/new-diff-only', title: 'Diff-only story', change: 'added' },
      { id: 'invariants/moved-ground', title: 'Moved ground', change: 'moved', moved: ['pkg/core'] },
    ],
  };
  const statusDoc = {
    schema: 'mirari.status/v1',
    commit: '2222222222222222222222222222222222222222',
    tree: '3333333333333333333333333333333333333333',
    dirty: false,
    units: [
      { id: 'stories/already-proved', path: 'intent/stories/already-proved.md', status: 'proved' },
      { id: 'stories/older-unproved', path: 'intent/stories/older-unproved.md', status: 'unproved', reason: 'no receipt' },
      { id: 'stories/reworded', path: 'intent/stories/reworded.md', status: 'stale', reason: 'words changed', proof: 'property', check: 'npm test' },
      { id: 'invariants/moved-ground', path: 'intent/invariants/moved-ground.md', status: 'stale', reason: 'covers moved' },
      { id: 'constraints/broken', path: 'intent/constraints/broken.md', status: 'failing', reason: 'check failed', proof: 'property', check: 'go test ./...' },
    ],
  };
  const galleryDoc = {
    schema: 'mirari.gallery-index/v1',
    index_current: false,
    summary: { screen_count: 1, story_count: 1, fresh: 1, stale: 1, invalid: 0, missing: 0 },
    screens: [
      { id: 'checkout', title: 'Checkout', route: '/checkout', promise: 'stories/reworded', status: 'stale', reason: 'moved', moved: ['web/checkout.css'], defects: [] },
    ],
    stories: [
      { id: 'checkout-flow', title: 'Checkout flow', promise: 'stories/reworded', status: 'fresh', reason: 'ok', moved: [], defects: [] },
    ],
  };

  const worklist = parseWorklist(diffDoc, statusDoc, galleryDoc);
  assert.deepEqual(
    worklist.map((item) => [item.id, item.reason]),
    [
      ['constraints/broken', 'failing'],
      ['invariants/moved-ground', 'stale'],
      ['stories/reworded', 'stale'],
      ['stories/older-unproved', 'unproved'],
      ['stories/new-diff-only', 'changed'],
    ],
  );
  const reworded = worklist.find((item) => item.id === 'stories/reworded');
  assert.equal(reworded.diffChange, 'modified');
  assert.deepEqual(reworded.diffFields, ['prose']);
  assert.equal(reworded.gallery.screens.length, 1);
  assert.equal(reworded.gallery.screens[0].status, 'stale');
  assert.equal(reworded.gallery.indexCurrent, false);

  const brief = buildPromiseBrief(reworded);
  assert.match(brief, /stories\/reworded/);
  assert.match(brief, /intent\/stories\/reworded\.md/);
  assert.match(brief, /Reason: stale/);
  assert.match(brief, /modified: prose/);
  assert.match(brief, /screen:checkout=stale/);
  assert.match(brief, /moved=web\/checkout\.css/);
  assert.match(brief, /mirari record stories\/reworded/);
  assert.match(brief, /mirari gallery render && mirari gallery check/);
});

test('parseWorklist throws on invalid schema or malformed structures', () => {
  assert.throws(() => parseWorklist({ schema: 'wrong/v1', changes: [] }), /unsupported mirari diff schema/);
  assert.throws(() => parseWorklist({ changes: 'nope' }), /invalid mirari diff JSON/);
  assert.throws(() => parseWorklist(null, { schema: 'wrong/v1', units: [] }), /unsupported mirari status schema/);
  assert.throws(() => parseWorklist(null, { units: 'nope' }), /invalid mirari status JSON/);
  assert.throws(() => parseWorklist(null, null, { screens: [] }), /invalid mirari gallery JSON/);
});

// --- stubbed mirari + stubbed chimera tests ----------------------------------------

test('empty worklist exits 0 as no-op and never invokes chimera', (t) => {
  const box = sandbox(t, 'empty');
  const mirariBin = writeStubMirari(box, {
    status: {
      json: {
        schema: 'mirari.status/v1',
        commit: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        tree: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
        dirty: false,
        units: [{ id: 'stories/login', path: 'intent/stories/login.md', status: 'proved' }],
      },
    },
    diff: {
      exitCode: 0,
      json: {
        schema: 'mirari.diff/v1',
        base: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        commit: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        tree: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
        dirty: false,
        changes: [],
      },
    },
  });
  const chimeraBin = writeStubChimera(box, { exitCode: 1, json: { pass: false } });

  const proc = runCli(box, [
    '--workdir', box.workdir,
    '--config', box.configPath,
    '--mirari-bin', mirariBin,
    '--chimera-bin', chimeraBin,
    '--json',
  ]);
  assert.equal(proc.status, 0, proc.stderr);
  const out = JSON.parse(proc.stdout);
  assert.deepEqual(out, {
    ok: true,
    workdir: box.workdir,
    worklist_count: 0,
    dispatched: 0,
    results: [],
  });
  assert.equal(readJsonLines(box.chimeraLog).length, 0);
  // gallery/manifest.json absent -> mirari gallery must not be called
  assert.deepEqual(readJsonLines(box.mirariLog), [
    ['status', '--json'],
    ['diff', '--json'],
  ]);
});

test('dispatches unproved, stale, and failing promises into chimera lane with --base and gallery context', (t) => {
  const box = sandbox(t, 'dispatch');
  mkdirSync(join(box.workdir, 'gallery'), { recursive: true });
  writeFileSync(join(box.workdir, 'gallery', 'manifest.json'), '{"screens":[],"stories":[]}\n');

  const mirariBin = writeStubMirari(box, {
    status: {
      json: {
        schema: 'mirari.status/v1',
        commit: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        tree: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
        dirty: false,
        units: [
          { id: 'stories/alpha', path: 'intent/stories/alpha.md', title: 'Alpha', status: 'unproved', proof: 'property', check: 'npm test', reason: 'no receipt' },
          { id: 'invariants/beta', path: 'intent/invariants/beta.md', title: 'Beta', status: 'stale', proof: 'property', check: 'go test ./...', reason: 'covers moved' },
          { id: 'constraints/gamma', path: 'intent/constraints/gamma.md', title: 'Gamma', status: 'failing', proof: 'property', check: './check.sh', reason: 'failed last run' },
        ],
      },
    },
    diff: {
      exitCode: 1,
      json: {
        schema: 'mirari.diff/v1',
        base: '0000111100001111000011110000111100001111',
        commit: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111',
        tree: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222',
        dirty: false,
        changes: [
          { id: 'stories/alpha', title: 'Alpha', change: 'added' },
          { id: 'invariants/beta', title: 'Beta', change: 'moved', moved: ['pkg/beta'] },
        ],
      },
    },
    gallery: {
      json: {
        schema: 'mirari.gallery-index/v1',
        index_current: true,
        summary: { screen_count: 1, story_count: 0, fresh: 0, stale: 1, invalid: 0, missing: 0 },
        screens: [
          { id: 'alpha-view', title: 'Alpha view', route: '/alpha', promise: 'stories/alpha', status: 'stale', reason: 'moved', moved: ['web/alpha.js'], defects: [] },
        ],
        stories: [],
      },
    },
  });

  const cap1 = `sha256:${'11111111'.repeat(8)}`;
  const cap2 = `sha256:${'22222222'.repeat(8)}`;
  const cap3 = `sha256:${'33333333'.repeat(8)}`;
  const chimeraBin = writeStubChimera(box, [
    { exitCode: 0, json: { schema: 'chimera.run/v1', pass: true, capsule: cap1 } },
    { exitCode: 0, json: { schema: 'chimera.run/v1', pass: true, capsule: cap2 } },
    { exitCode: 0, json: { schema: 'chimera.run/v1', pass: true, capsule: cap3 } },
  ]);

  const proc = runCli(box, [
    '--workdir', box.workdir,
    '--base', 'HEAD~1',
    '--profile', 'staging',
    '--lane', 'fast-builder',
    '--repo', 'acme/widget',
    '--config', box.configPath,
    '--mirari-bin', mirariBin,
    '--chimera-bin', chimeraBin,
    '--json',
  ]);
  assert.equal(proc.status, 0, proc.stderr);

  const out = JSON.parse(proc.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.worklist_count, 3);
  assert.equal(out.dispatched, 3);
  assert.deepEqual(out.results, [
    { promise: 'constraints/gamma', reason: 'failing', status: 'ok', capsule: cap1, error: null },
    { promise: 'invariants/beta', reason: 'stale', status: 'ok', capsule: cap2, error: null },
    { promise: 'stories/alpha', reason: 'unproved', status: 'ok', capsule: cap3, error: null },
  ]);

  // Exact Mirari CLI syntax: `mirari diff HEAD~1 --json` + `mirari gallery --json`
  assert.deepEqual(readJsonLines(box.mirariLog), [
    ['status', '--json'],
    ['diff', 'HEAD~1', '--json'],
    ['gallery', '--json'],
  ]);

  // Verify exact chimera invocations
  const chimeraCalls = readJsonLines(box.chimeraLog);
  assert.equal(chimeraCalls.length, 3);
  for (const argv of chimeraCalls) {
    assert.equal(argv[0], '--config');
    assert.equal(argv[1], box.configPath);
    assert.equal(argv[2], '--profile');
    assert.equal(argv[3], 'staging');
    assert.equal(argv[4], 'lane');
    assert.equal(argv[5], '--lane');
    assert.equal(argv[6], 'fast-builder');
    assert.equal(argv[7], '--intent');
    assert.match(argv[8], INTENT_PATTERN);
    assert.equal(argv[9], '--repo');
    assert.equal(argv[10], 'acme/widget');
    assert.equal(argv[11], '--brief');
    assert.equal(argv[13], '--json');
  }
  const alphaBrief = chimeraCalls[2][12];
  assert.match(alphaBrief, /stories\/alpha/);
  assert.match(alphaBrief, /screen:alpha-view=stale/);
  assert.match(alphaBrief, /mirari record stories\/alpha && mirari gallery check/);
});

test('--max-promises bounds blast radius per run', (t) => {
  const box = sandbox(t, 'max-promises');
  const units = Array.from({ length: 7 }, (_, i) => ({
    id: `stories/p-${i + 1}`,
    path: `intent/stories/p-${i + 1}.md`,
    status: 'unproved',
  }));
  const mirariBin = writeStubMirari(box, {
    status: { json: { schema: 'mirari.status/v1', commit: 'abcd', tree: 'ef01', units } },
    diff: { exitCode: 0, json: { schema: 'mirari.diff/v1', base: 'abcd', commit: 'abcd', tree: 'ef01', changes: [] } },
  });
  const chimeraBin = writeStubChimera(box, { exitCode: 0, json: { pass: true, capsule: VALID_CAPSULE } });

  const out = runMirariReconcile({
    env: cleanEnv(),
    home: box.home,
    workdir: box.workdir,
    config: box.configPath,
    mirariBin,
    chimeraBin,
    maxPromises: 2,
  });
  assert.equal(out.ok, true);
  assert.equal(out.worklist_count, 7);
  assert.equal(out.dispatched, 2);
  assert.equal(out.results.length, 2);
  assert.equal(readJsonLines(box.chimeraLog).length, 2);
});

test('--dry-run --json computes worklist and chimera invocations without running chimera', (t) => {
  const box = sandbox(t, 'dry-run');
  const mirariBin = writeStubMirari(box, {
    status: {
      json: {
        schema: 'mirari.status/v1',
        commit: 'aaaa',
        tree: 'bbbb',
        units: [
          { id: 'stories/one', path: 'intent/stories/one.md', status: 'unproved' },
          { id: 'stories/two', path: 'intent/stories/two.md', status: 'stale' },
        ],
      },
    },
    diff: { exitCode: 0, json: { schema: 'mirari.diff/v1', base: 'aaaa', commit: 'aaaa', tree: 'bbbb', changes: [] } },
  });
  const chimeraBin = writeStubChimera(box, { exitCode: 1, json: { pass: false } });

  const proc = runCli(box, [
    '--workdir', box.workdir,
    '--config', box.configPath,
    '--mirari-bin', mirariBin,
    '--chimera-bin', chimeraBin,
    '--dry-run',
    '--json',
  ]);
  assert.equal(proc.status, 0, proc.stderr);
  const out = JSON.parse(proc.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.worklist_count, 2);
  assert.equal(out.dispatched, 0);
  assert.equal(out.results.length, 2);
  assert.equal(out.results[0].promise, 'stories/two');
  assert.equal(out.results[0].status, 'dry-run');
  assert.equal(out.results[0].command[0], chimeraBin);
  assert.ok(out.results[0].command.includes('--json'));
  assert.match(out.results[0].brief, /mirari record stories\/two/);
  assert.equal(readJsonLines(box.chimeraLog).length, 0);
});

test('fails closed on missing or non-directory workdir', (t) => {
  const box = sandbox(t, 'bad-workdir');
  const missing = join(box.dir, 'does-not-exist');
  const procMissing = runCli(box, ['--workdir', missing, '--json']);
  assert.equal(procMissing.status, 1);
  const parsedMissing = JSON.parse(procMissing.stdout);
  assert.equal(parsedMissing.ok, false);
  assert.match(parsedMissing.error, /workdir unusable/);

  const filePath = join(box.dir, 'not-a-dir.txt');
  writeFileSync(filePath, 'hello\n');
  const procFile = runCli(box, ['--workdir', filePath, '--json']);
  assert.equal(procFile.status, 1);
  const parsedFile = JSON.parse(procFile.stdout);
  assert.equal(parsedFile.ok, false);
  assert.match(parsedFile.error, /not a directory/);
});

test('fails closed on mirari errors and invalid JSON output', (t) => {
  const box = sandbox(t, 'bad-mirari');

  // Invalid JSON from mirari status
  const badStatusBin = writeStubMirari(box, {
    status: { exitCode: 0, rawStdout: 'not-json\n' },
  });
  const res1 = runMirariReconcile({ env: cleanEnv(), home: box.home, workdir: box.workdir, mirariBin: badStatusBin });
  assert.equal(res1.ok, false);
  assert.match(res1.error, /invalid JSON/);

  // Exit 2 from mirari diff
  const badDiffBin = writeStubMirari(box, {
    status: { json: { schema: 'mirari.status/v1', units: [] } },
    diff: { exitCode: 2, stderr: 'bad revision' },
  });
  const res2 = runMirariReconcile({ env: cleanEnv(), home: box.home, workdir: box.workdir, mirariBin: badDiffBin });
  assert.equal(res2.ok, false);
  assert.match(res2.error, /mirari diff exited 2/);

  // Gallery manifest exists, but mirari gallery returns bad JSON
  mkdirSync(join(box.workdir, 'gallery'), { recursive: true });
  writeFileSync(join(box.workdir, 'gallery', 'manifest.json'), '{}');
  const badGalleryBin = writeStubMirari(box, {
    status: { json: { schema: 'mirari.status/v1', units: [] } },
    diff: { exitCode: 0, json: { schema: 'mirari.diff/v1', changes: [] } },
    gallery: { exitCode: 0, rawStdout: '{broken' },
  });
  const res3 = runMirariReconcile({ env: cleanEnv(), home: box.home, workdir: box.workdir, mirariBin: badGalleryBin });
  assert.equal(res3.ok, false);
  assert.match(res3.error, /mirari gallery returned invalid JSON/);
});

test('fails closed when chimera lane exits non-zero or reports pass !== true', (t) => {
  const box = sandbox(t, 'bad-chimera');
  const mirariBin = writeStubMirari(box, {
    status: {
      json: {
        schema: 'mirari.status/v1',
        commit: 'aaaa',
        tree: 'bbbb',
        units: [
          { id: 'stories/one', path: 'intent/stories/one.md', status: 'failing' },
          { id: 'stories/two', path: 'intent/stories/two.md', status: 'unproved' },
        ],
      },
    },
    diff: { exitCode: 0, json: { schema: 'mirari.diff/v1', changes: [] } },
  });

  // First exits 0 with pass:false, second exits 1
  const chimeraBin = writeStubChimera(box, [
    { exitCode: 0, json: { schema: 'chimera.run/v1', pass: false, capsule: VALID_CAPSULE, message: 'verifier failed' } },
    { exitCode: 1, stderr: 'sandbox timeout', json: { schema: 'chimera.error/v1', message: 'sandbox timeout' } },
  ]);

  const proc = runCli(box, [
    '--workdir', box.workdir,
    '--config', box.configPath,
    '--mirari-bin', mirariBin,
    '--chimera-bin', chimeraBin,
    '--json',
  ]);
  assert.equal(proc.status, 1);
  const out = JSON.parse(proc.stdout);
  assert.equal(out.ok, false);
  assert.equal(out.worklist_count, 2);
  assert.equal(out.dispatched, 2);
  assert.equal(out.results[0].status, 'failed');
  assert.equal(out.results[0].capsule, VALID_CAPSULE);
  assert.match(out.results[0].error, /pass !== true/);
  assert.equal(out.results[1].status, 'failed');
  assert.match(out.results[1].error, /chimera exited 1/);
});

test('CLI exits 2 on usage errors', (t) => {
  const box = sandbox(t, 'usage');
  assert.equal(runCli(box, ['--unknown-flag']).status, 2);
  assert.equal(runCli(box, ['--max-promises', '0']).status, 2);
  assert.equal(runCli(box, ['--base', '--inject']).status, 2);
});

// --- real MIRARI_BIN end-to-end integration tests ----------------------------------

function git(cwd, args) {
  const proc = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Acme Tester',
      GIT_AUTHOR_EMAIL: 'tester@example.com',
      GIT_COMMITTER_NAME: 'Acme Tester',
      GIT_COMMITTER_EMAIL: 'tester@example.com',
    },
  });
  assert.equal(proc.status, 0, `git ${args.join(' ')} failed: ${proc.stderr}`);
  return proc.stdout.trim();
}

function runMirari(cwd, args) {
  const proc = spawnSync(MIRARI_BIN, args, { cwd, encoding: 'utf8' });
  return proc;
}

// Builds a minimal valid solid-color RGBA PNG with exact width x height (pure Node stdlib).
function makePng(width, height) {
  const crcTable = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[i] = c >>> 0;
  }
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i += 1) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const typeBuf = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([len, typeBuf, data, crcBuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  const rowLen = 1 + width * 3;
  const raw = Buffer.alloc(rowLen * height, 0);
  const idat = deflateSync(raw);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', idat),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

test(
  'real MIRARI_BIN end-to-end: clean repo, changed/stale/unproved/failing worklist, and real gallery JSON',
  { skip: !MIRARI_BIN && 'set MIRARI_BIN to run real mirari integration test' },
  (t) => {
    const box = sandbox(t, 'real-mirari');
    const repo = box.workdir;
    git(repo, ['init', '-b', 'main']);

    assert.equal(runMirari(repo, ['init']).status, 0);

    mkdirSync(join(repo, 'src'), { recursive: true });
    writeFileSync(join(repo, 'src', 'app.txt'), 'v1\n');
    writeFileSync(join(repo, 'src', 'balance.txt'), 'ok\n');

    writeFileSync(
      join(repo, 'intent', 'stories', 'checkout.md'),
      `---
proof: property
check: test -f src/app.txt
covers: src/app.txt
---
# Checkout completes cleanly

A shopper completes checkout and receives a receipt.
`,
    );
    writeFileSync(
      join(repo, 'intent', 'invariants', 'balance-non-negative.md'),
      `---
proof: property
check: grep -q ok src/balance.txt
covers: src/balance.txt
---
# Account balance never goes negative

Every debit checks available balance before settling.
`,
    );
    assert.equal(runMirari(repo, ['render']).status, 0);
    git(repo, ['add', '-A']);
    git(repo, ['commit', '-m', 'initial promises']);

    // Record passing receipts for both promises and commit
    assert.equal(runMirari(repo, ['record', '--all']).status, 0);
    git(repo, ['add', '-A']);
    git(repo, ['commit', '-m', 'record baseline proofs']);
    const baseSha = git(repo, ['rev-parse', 'HEAD']);

    // 1. All proved => empty worklist no-op, zero chimera invocations
    const stubChimeraClean = writeStubChimera(box, { exitCode: 1, json: { pass: false } });
    const cleanOut = runMirariReconcile({
      env: cleanEnv(),
      home: box.home,
      workdir: repo,
      base: baseSha,
      config: box.configPath,
      mirariBin: MIRARI_BIN,
      chimeraBin: stubChimeraClean,
    });
    assert.equal(cleanOut.ok, true, cleanOut.error);
    assert.equal(cleanOut.worklist_count, 0);
    assert.equal(cleanOut.dispatched, 0);
    assert.deepEqual(cleanOut.results, []);
    assert.equal(readJsonLines(box.chimeraLog).length, 0);

    // 2. Introduce all real states:
    //    - failing: break src/balance.txt and record failing receipt
    //    - stale (reworded): modify prose of stories/checkout
    //    - unproved (added): add stories/export-csv without a receipt
    writeFileSync(join(repo, 'src', 'balance.txt'), 'negative\n');
    const failRecord = runMirari(repo, ['record', 'invariants/balance-non-negative']);
    assert.equal(failRecord.status, 1);

    writeFileSync(
      join(repo, 'intent', 'stories', 'checkout.md'),
      `---
proof: property
check: test -f src/app.txt
covers: src/app.txt
---
# Checkout completes cleanly

A shopper completes checkout and receives an itemized receipt.
`,
    );
    writeFileSync(
      join(repo, 'intent', 'stories', 'export-csv.md'),
      `---
proof: property
check: test -f src/app.txt
covers: src/app.txt
---
# Export ledger as CSV

An operator downloads the transaction list as UTF-8 CSV.
`,
    );
    assert.equal(runMirari(repo, ['render']).status, 0);

    // 3. Add a real gallery/manifest.json with valid 1440x900 and 390x844 PNGs so real `mirari gallery --json` reports fresh
    mkdirSync(join(repo, 'gallery', 'screens'), { recursive: true });
    const desktopPng = makePng(1440, 900);
    const phonePng = makePng(390, 844);
    const desktopPath = join(repo, 'gallery', 'screens', 'checkout-desktop.png');
    const phonePath = join(repo, 'gallery', 'screens', 'checkout-phone.png');
    writeFileSync(desktopPath, desktopPng);
    writeFileSync(phonePath, phonePng);
    const desktopSha = createHash('sha256').update(desktopPng).digest('hex');
    const phoneSha = createHash('sha256').update(phonePng).digest('hex');

    const manifest = {
      schema: 'mirari.gallery/v1',
      screens: [
        {
          id: 'checkout-screen',
          title: 'Checkout screen',
          route: '/checkout',
          promise: 'stories/checkout',
          viewport_desktop: {
            path: 'gallery/screens/checkout-desktop.png',
            width: 1440,
            height: 900,
            sha256: desktopSha,
          },
          viewport_mobile: {
            path: 'gallery/screens/checkout-phone.png',
            width: 390,
            height: 844,
            sha256: phoneSha,
          },
          covers: ['src/app.txt'],
          captured_at: '2026-12-03T19:00:00Z',
          commit: baseSha,
        },
      ],
      stories: [],
    };
    writeFileSync(join(repo, 'gallery', 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
    assert.equal(runMirari(repo, ['gallery', 'render']).status, 0);
    assert.equal(runMirari(repo, ['gallery', 'check']).status, 0);

    // Commit so HEAD has updated PRODUCT.md
    git(repo, ['add', '-A']);
    git(repo, ['commit', '-m', 'update promises and gallery']);

    // Verify canonical folio intent matches git ls-tree hash of PRODUCT.md
    const folioIntent = computeFolioIntent(repo);
    assert.match(folioIntent, INTENT_PATTERN);

    // Run CLI in --dry-run --json against real MIRARI_BIN
    const dryProc = runCli(box, [
      '--workdir', repo,
      '--base', baseSha,
      '--config', box.configPath,
      '--mirari-bin', MIRARI_BIN,
      '--chimera-bin', stubChimeraClean,
      '--dry-run',
      '--json',
    ]);
    assert.equal(dryProc.status, 0, dryProc.stderr);
    const dryOut = JSON.parse(dryProc.stdout);
    assert.equal(dryOut.ok, true);
    assert.equal(dryOut.worklist_count, 3);
    assert.equal(dryOut.dispatched, 0);
    assert.deepEqual(
      dryOut.results.map((r) => [r.promise, r.reason, r.status]),
      [
        ['invariants/balance-non-negative', 'failing', 'dry-run'],
        ['stories/checkout', 'stale', 'dry-run'],
        ['stories/export-csv', 'unproved', 'dry-run'],
      ],
    );
    const checkoutResult = dryOut.results.find((r) => r.promise === 'stories/checkout');
    assert.match(checkoutResult.brief, /modified: prose/);
    assert.match(checkoutResult.brief, /screen:checkout-screen=fresh/);
    assert.match(checkoutResult.brief, /mirari record stories\/checkout/);
    assert.match(checkoutResult.brief, /mirari gallery check/);

    // Now run full dispatch against real MIRARI_BIN + stubbed passing chimera
    const stubChimeraPass = writeStubChimera(box, {
      exitCode: 0,
      json: { schema: 'chimera.run/v1', pass: true, capsule: VALID_CAPSULE },
    });
    const fullProc = runCli(box, [
      '--workdir', repo,
      '--base', baseSha,
      '--config', box.configPath,
      '--mirari-bin', MIRARI_BIN,
      '--chimera-bin', stubChimeraPass,
      '--max-promises', '2',
      '--json',
    ]);
    assert.equal(fullProc.status, 0, fullProc.stderr);
    const fullOut = JSON.parse(fullProc.stdout);
    assert.equal(fullOut.ok, true);
    assert.equal(fullOut.worklist_count, 3);
    assert.equal(fullOut.dispatched, 2);
    assert.equal(fullOut.results.length, 2);
    assert.match(fullOut.results[0].capsule, CAPSULE_PATTERN);
    assert.equal(readJsonLines(box.chimeraLog).length, 2);
  },
);
