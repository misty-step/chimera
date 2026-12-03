// Run: node --test contrib/canary/chimera-agy-canary.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CANARY_BRIEF,
  CAPSULE_PATTERN,
  buildChimeraArgs,
  defaultPaths,
  parseChimeraOutput,
  resolveSettings,
  runCanary,
} from './chimera-agy-canary.mjs';

const canaryScript = fileURLToPath(new URL('./chimera-agy-canary.mjs', import.meta.url));
const unitDir = fileURLToPath(new URL('.', import.meta.url));
const VALID_CAPSULE = `sha256:${'a1b2c3d4'.repeat(8)}`;

// An environment with every CHIMERA_CANARY_* variable removed, so the host running the
// tests cannot leak its own canary configuration into them.
function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('CHIMERA_CANARY_')) delete env[key];
  return { ...env, ...extra };
}

function sandbox(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), `agy-canary-${prefix}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return {
    dir,
    home: join(dir, 'home'),
    statusFile: join(dir, 'state', 'agy-canary.json'),
    inboxFile: join(dir, 'state', 'wake-inbox.jsonl'),
    boardArgsFile: join(dir, 'board-args.json'),
    argsFile: join(dir, 'chimera-args.txt'),
    cwdFile: join(dir, 'chimera-cwd.txt'),
  };
}

function fakeChimera(box, { stdout, exitCode = 0 }) {
  const bin = join(box.dir, 'chimera');
  writeFileSync(bin, `#!/bin/sh
printf '%s\\n' "$@" > ${JSON.stringify(box.argsFile)}
pwd -P > ${JSON.stringify(box.cwdFile)}
cat <<'CHIMERA_EOF'
${stdout}
CHIMERA_EOF
exit ${exitCode}
`, { mode: 0o755 });
  return bin;
}

function recordingBoard(box) {
  const cli = join(box.dir, 'fake-board-cli.mjs');
  writeFileSync(cli, `import { writeFileSync } from 'node:fs';
writeFileSync(${JSON.stringify(box.boardArgsFile)}, JSON.stringify(process.argv.slice(2)));
`);
  return cli;
}

function runCli(box, args, env = {}, cwd = undefined) {
  return spawnSync(process.execPath, [canaryScript, ...args], {
    encoding: 'utf8',
    env: cleanEnv({ HOME: box.home, ...env }),
    cwd,
  });
}

// Reads the wake inbox with the same rules as a strict consumer: complete lines, 64-hex
// IDs, pending-before-acked transitions. Returns pending records.
function pendingInbox(path) {
  const log = readFileSync(path, 'utf8');
  assert.ok(log.endsWith('\n'), 'inbox must end with a complete record');
  const items = new Map();
  for (const line of log.split('\n').slice(0, -1)) {
    const record = JSON.parse(line);
    assert.match(record.id, /^[a-f0-9]{64}$/);
    if (record.status === 'pending') {
      assert.ok(!items.has(record.id), 'duplicate pending id');
      items.set(record.id, record);
    } else if (record.status === 'acked') {
      items.delete(record.id);
    } else {
      assert.fail(`invalid inbox status ${record.status}`);
    }
  }
  return [...items.values()];
}

function mode(path) {
  return statSync(path).mode & 0o777;
}

// --- argument and settings contract -------------------------------------------------

test('buildChimeraArgs uses the generic defaults', () => {
  assert.deepEqual(buildChimeraArgs('/home/user/.config/chimera/chimera.yaml'), [
    '--config', '/home/user/.config/chimera/chimera.yaml',
    '--profile', 'default',
    'lane',
    '--lane', 'gemini-canary',
    '--intent', 'folio',
    '--repo', 'acme/example',
    '--brief', CANARY_BRIEF,
    '--json',
  ]);
});

test('buildChimeraArgs honours custom profile, lane, repo, brief, and config', () => {
  assert.deepEqual(
    buildChimeraArgs('/etc/acme/chimera.yaml', { profile: 'prod', lane: 'agy-lane', repo: 'acme/widgets', brief: 'say hi' }),
    [
      '--config', '/etc/acme/chimera.yaml',
      '--profile', 'prod',
      'lane',
      '--lane', 'agy-lane',
      '--intent', 'folio',
      '--repo', 'acme/widgets',
      '--brief', 'say hi',
      '--json',
    ],
  );
});

test('resolveSettings: defaults, CHIMERA_CANARY_* env fallback, and CLI-over-env precedence', () => {
  const home = '/home/user';
  const defaults = resolveSettings({}, {}, home);
  assert.deepEqual(defaults, {
    profile: 'default',
    lane: 'gemini-canary',
    repo: 'acme/example',
    brief: CANARY_BRIEF,
    boardChannel: 'ops',
    chimeraBin: 'chimera',
    config: '/home/user/.config/chimera/chimera.yaml',
    statusFile: '/home/user/.local/share/chimera/agy-canary.json',
    inboxFile: null,
    boardCli: null,
    workdir: null,
  });
  assert.deepEqual(defaultPaths(home), {
    config: defaults.config,
    statusFile: defaults.statusFile,
  });

  const env = {
    CHIMERA_CANARY_PROFILE: 'env-profile',
    CHIMERA_CANARY_LANE: 'env-lane',
    CHIMERA_CANARY_REPO: 'acme/env-repo',
    CHIMERA_CANARY_CONFIG: '~/env/chimera.yaml',
    CHIMERA_CANARY_STATUS_FILE: '/var/tmp/env-status.json',
    CHIMERA_CANARY_INBOX_FILE: '~/env/inbox.jsonl',
    CHIMERA_CANARY_BOARD_CLI: '/opt/board/cli.mjs',
    CHIMERA_CANARY_BOARD_CHANNEL: 'alerts',
    CHIMERA_CANARY_BIN: '/opt/chimera/bin/chimera',
    CHIMERA_CANARY_BRIEF: 'env brief',
    CHIMERA_CANARY_WORKDIR: '~/src/example',
  };
  const fromEnv = resolveSettings({}, env, home);
  assert.deepEqual(fromEnv, {
    profile: 'env-profile',
    lane: 'env-lane',
    repo: 'acme/env-repo',
    brief: 'env brief',
    boardChannel: 'alerts',
    chimeraBin: '/opt/chimera/bin/chimera',
    config: '/home/user/env/chimera.yaml',
    statusFile: '/var/tmp/env-status.json',
    inboxFile: '/home/user/env/inbox.jsonl',
    boardCli: '/opt/board/cli.mjs',
    workdir: '/home/user/src/example',
  });
  assert.deepEqual(buildChimeraArgs(fromEnv.config, fromEnv), [
    '--config', '/home/user/env/chimera.yaml',
    '--profile', 'env-profile',
    'lane',
    '--lane', 'env-lane',
    '--intent', 'folio',
    '--repo', 'acme/env-repo',
    '--brief', 'env brief',
    '--json',
  ]);

  const cliWins = resolveSettings({ profile: 'cli-profile', repo: 'acme/cli-repo', boardChannel: 'cli-chan' }, env, home);
  assert.equal(cliWins.profile, 'cli-profile');
  assert.equal(cliWins.repo, 'acme/cli-repo');
  assert.equal(cliWins.boardChannel, 'cli-chan');
  assert.equal(cliWins.lane, 'env-lane', 'unset CLI options still fall back to env');
  assert.equal(resolveSettings({ workdir: '/srv/flag-tree' }, env, home).workdir, '/srv/flag-tree');

  const blankEnv = resolveSettings({}, { CHIMERA_CANARY_PROFILE: '', CHIMERA_CANARY_INBOX_FILE: '' }, home);
  assert.equal(blankEnv.profile, 'default', 'blank env values do not erase defaults');
  assert.equal(blankEnv.inboxFile, null);
});

test('parseChimeraOutput takes the last JSON object line after log noise', () => {
  assert.equal(parseChimeraOutput(''), null);
  assert.equal(parseChimeraOutput('not json'), null);
  assert.deepEqual(parseChimeraOutput('starting\n{"pass":false}\nprogress\n{"pass":true}\n'), { pass: true });
  assert.ok(CAPSULE_PATTERN.test(VALID_CAPSULE));
  assert.ok(!CAPSULE_PATTERN.test(`sha256:${'A'.repeat(64)}`));
});

// --- end-to-end CLI ------------------------------------------------------------------

test('--dry-run --json passes, writes atomic status JSON under 0700/0600, and emits no alerts', (t) => {
  const box = sandbox(t, 'dry');
  const board = recordingBoard(box);
  const proc = runCli(box, [
    '--dry-run', '--json',
    '--status-file', box.statusFile,
    '--inbox-file', box.inboxFile,
    '--board-cli', board,
  ]);

  assert.equal(proc.status, 0, proc.stderr);
  const printed = JSON.parse(proc.stdout.trim());
  const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
  assert.deepEqual(printed, written);
  assert.deepEqual(Object.keys(written), ['ts', 'ok', 'capsule', 'durationMs', 'error']);
  assert.equal(written.ok, true);
  assert.equal(written.capsule, 'dry-run');
  assert.equal(written.error, null);
  assert.ok(!Number.isNaN(Date.parse(written.ts)));
  assert.equal(typeof written.durationMs, 'number');
  assert.equal(mode(box.statusFile), 0o600);
  assert.equal(mode(join(box.dir, 'state')), 0o700);
  assert.ok(!existsSync(box.inboxFile), 'passing canary must not write wake-inbox alerts');
  assert.ok(!existsSync(box.boardArgsFile), 'passing canary must not post to the board');
});

test('--dry-run defaults the status file to ~/.local/share/chimera/agy-canary.json', (t) => {
  const box = sandbox(t, 'default-status');
  const proc = runCli(box, ['--dry-run', '--json']);
  assert.equal(proc.status, 0, proc.stderr);
  const written = JSON.parse(readFileSync(join(box.home, '.local/share/chimera/agy-canary.json'), 'utf8'));
  assert.equal(written.ok, true);
});

test('passes against a stubbed chimera with a valid sha256 capsule and sends the exact argv', (t) => {
  const box = sandbox(t, 'pass');
  const config = join(box.dir, 'chimera.yaml');
  const bin = fakeChimera(box, {
    stdout: JSON.stringify({ pass: true, capsule: VALID_CAPSULE, lane: { harness: 'agy' }, output: 'abc1234 AGY_CANARY_OK' }),
  });
  const proc = runCli(box, [
    '--json',
    '--config', config,
    '--chimera-bin', bin,
    '--status-file', box.statusFile,
    '--inbox-file', box.inboxFile,
  ]);

  assert.equal(proc.status, 0, proc.stderr);
  const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
  assert.equal(written.ok, true);
  assert.equal(written.capsule, VALID_CAPSULE);
  assert.equal(written.error, null);
  assert.deepEqual(readFileSync(box.argsFile, 'utf8').trim().split('\n'), buildChimeraArgs(config));
  assert.ok(!existsSync(box.inboxFile));
});

test('CHIMERA_CANARY_* env configures the run and CLI flags override env', (t) => {
  const box = sandbox(t, 'env');
  const bin = fakeChimera(box, { stdout: JSON.stringify({ pass: true, capsule: VALID_CAPSULE }) });
  const envConfig = join(box.dir, 'env.yaml');
  const proc = runCli(box, ['--json', '--repo', 'acme/from-flag'], {
    CHIMERA_CANARY_BIN: bin,
    CHIMERA_CANARY_PROFILE: 'from-env',
    CHIMERA_CANARY_LANE: 'agy-from-env',
    CHIMERA_CANARY_REPO: 'acme/from-env',
    CHIMERA_CANARY_CONFIG: envConfig,
    CHIMERA_CANARY_STATUS_FILE: box.statusFile,
    CHIMERA_CANARY_BRIEF: 'env brief',
  });

  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(JSON.parse(readFileSync(box.statusFile, 'utf8')).ok, true);
  assert.deepEqual(
    readFileSync(box.argsFile, 'utf8').trim().split('\n'),
    buildChimeraArgs(envConfig, { profile: 'from-env', lane: 'agy-from-env', repo: 'acme/from-flag', brief: 'env brief' }),
  );
});

test('--workdir and CHIMERA_CANARY_WORKDIR set the cwd of the spawned chimera process', (t) => {
  const box = sandbox(t, 'workdir');
  const bin = fakeChimera(box, { stdout: JSON.stringify({ pass: true, capsule: VALID_CAPSULE }) });
  const launchDir = join(box.dir, 'launch');
  const flagTree = join(box.dir, 'flag-worktree');
  const envTree = join(box.home, 'env-worktree');
  for (const dir of [launchDir, flagTree, envTree]) mkdirSync(dir, { recursive: true });
  const spawnedCwd = () => readFileSync(box.cwdFile, 'utf8').trim();
  const common = ['--json', '--chimera-bin', bin, '--status-file', box.statusFile];

  // Unset: chimera inherits the canary's own working directory.
  let proc = runCli(box, common, {}, launchDir);
  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(spawnedCwd(), realpathSync(launchDir));

  // --workdir sets the cwd.
  rmSync(box.cwdFile);
  proc = runCli(box, [...common, '--workdir', flagTree], {}, launchDir);
  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(spawnedCwd(), realpathSync(flagTree));

  // CHIMERA_CANARY_WORKDIR sets the cwd, with a leading ~/ expanded against HOME.
  rmSync(box.cwdFile);
  proc = runCli(box, common, { CHIMERA_CANARY_WORKDIR: '~/env-worktree' }, launchDir);
  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(spawnedCwd(), realpathSync(envTree));

  // The flag wins over the variable.
  rmSync(box.cwdFile);
  proc = runCli(box, [...common, '--workdir', flagTree], { CHIMERA_CANARY_WORKDIR: envTree }, launchDir);
  assert.equal(proc.status, 0, proc.stderr);
  assert.equal(spawnedCwd(), realpathSync(flagTree));

  // A missing workdir fails closed without spawning chimera.
  rmSync(box.cwdFile);
  proc = runCli(box, [...common, '--inbox-file', box.inboxFile, '--workdir', join(box.dir, 'missing')], {}, launchDir);
  assert.equal(proc.status, 1);
  assert.match(JSON.parse(proc.stdout.trim()).error, /chimera workdir unusable: ENOENT/);
  assert.ok(!existsSync(box.cwdFile), 'chimera must not run from an unusable workdir');
  assert.equal(pendingInbox(box.inboxFile).length, 1);
});

test('fails closed on exit-0 output that is not an unambiguous agy pass', (t) => {
  const cases = [
    { name: 'empty object', stdout: '{}', errorMatch: /pass !== true/, capsule: null },
    { name: 'no output', stdout: '', errorMatch: /without valid JSON object output/, capsule: null },
    { name: 'non-JSON output', stdout: 'AGY_CANARY_OK', errorMatch: /without valid JSON object output/, capsule: null },
    { name: 'JSON array', stdout: '[]', errorMatch: /without valid JSON object output/, capsule: null },
    { name: 'missing capsule', stdout: { pass: true }, errorMatch: /missing valid sha256 capsule \(got missing\/null\)/, capsule: null },
    { name: 'null capsule', stdout: { pass: true, capsule: null }, errorMatch: /missing valid sha256 capsule/, capsule: null },
    { name: 'non-sha256 capsule', stdout: { pass: true, capsule: 'cap_canary_12345' }, errorMatch: /missing valid sha256 capsule \(got cap_canary_12345\)/, capsule: null },
    { name: 'pass false', stdout: { pass: false, capsule: VALID_CAPSULE }, errorMatch: /pass !== true\): pass=false/, capsule: VALID_CAPSULE },
    { name: 'pass string', stdout: { pass: 'true', capsule: VALID_CAPSULE }, errorMatch: /pass !== true/, capsule: VALID_CAPSULE },
    { name: 'wrong lane harness', stdout: { pass: true, capsule: VALID_CAPSULE, lane: { harness: 'codex' } }, errorMatch: /unexpected lane\.harness: codex/, capsule: VALID_CAPSULE },
    { name: 'parsed error', stdout: { pass: true, capsule: VALID_CAPSULE, error: 'quota warning' }, errorMatch: /reported error: quota warning/, capsule: VALID_CAPSULE },
  ];

  for (const tc of cases) {
    const box = sandbox(t, 'strict');
    const bin = fakeChimera(box, { stdout: typeof tc.stdout === 'string' ? tc.stdout : JSON.stringify(tc.stdout) });
    const board = recordingBoard(box);
    const proc = runCli(box, [
      '--json',
      '--chimera-bin', bin,
      '--status-file', box.statusFile,
      '--inbox-file', box.inboxFile,
      '--board-cli', board,
    ]);

    assert.equal(proc.status, 1, `expected exit 1 for ${tc.name}`);
    const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
    assert.equal(written.ok, false, `expected ok=false for ${tc.name}`);
    assert.equal(written.capsule, tc.capsule, `unexpected capsule for ${tc.name}`);
    assert.match(written.error, tc.errorMatch, `unexpected error for ${tc.name}: ${written.error}`);
    const alerts = pendingInbox(box.inboxFile);
    assert.equal(alerts.length, 1, `expected one wake alert for ${tc.name}`);
    assert.equal(alerts[0].error, written.error);
    const boardArgs = JSON.parse(readFileSync(box.boardArgsFile, 'utf8'));
    assert.equal(boardArgs[1], 'ops', `expected board alert for ${tc.name}`);
  }
});

test('fails closed when the chimera binary cannot be spawned', (t) => {
  const box = sandbox(t, 'spawn');
  const proc = runCli(box, [
    '--json',
    '--chimera-bin', join(box.dir, 'does-not-exist'),
    '--status-file', box.statusFile,
    '--inbox-file', box.inboxFile,
  ]);
  assert.equal(proc.status, 1);
  const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
  assert.equal(written.ok, false);
  assert.match(written.error, /chimera spawn failed: ENOENT/);
  assert.equal(pendingInbox(box.inboxFile).length, 1);
});

test('--mock-fail --mock-error writes status, a locked wake-inbox alert, posts to the board, and exits 1', (t) => {
  const box = sandbox(t, 'mock-fail');
  const board = recordingBoard(box);
  const proc = runCli(box, [
    '--mock-fail', '--mock-error', 'agy oauth session expired',
    '--json',
    '--status-file', box.statusFile,
    '--inbox-file', box.inboxFile,
    '--board-cli', board,
    '--board-channel', 'acme-alerts',
    '--lane', 'agy-lane',
  ]);

  assert.equal(proc.status, 1);
  const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
  assert.deepEqual(JSON.parse(proc.stdout.trim()), written);
  assert.equal(written.ok, false);
  assert.equal(written.error, 'agy oauth session expired');
  assert.equal(written.capsule, null);

  const alerts = pendingInbox(box.inboxFile);
  assert.equal(alerts.length, 1);
  const [alert] = alerts;
  assert.match(alert.id, /^[a-f0-9]{64}$/);
  assert.deepEqual(
    { ...alert, id: undefined, message: undefined },
    {
      id: undefined,
      ts: written.ts,
      status: 'pending',
      priority: 'high',
      urgency: 'immediate',
      kind: 'agy-canary-alert',
      source: 'chimera-agy-canary',
      lane: 'agy-lane',
      capsule: null,
      error: 'agy oauth session expired',
      message: undefined,
    },
  );
  assert.equal(alert.message, '[ALERT][HIGH] Chimera agy canary FAILED (agy-lane): agy oauth session expired');
  assert.equal(mode(box.inboxFile), 0o600);
  assert.equal(mode(`${box.inboxFile}.lock`), 0o600, 'inbox append must go through the flock lock file');

  const boardArgs = JSON.parse(readFileSync(box.boardArgsFile, 'utf8'));
  assert.deepEqual(boardArgs, [
    'post', 'acme-alerts',
    '--kind', 'blocker',
    '--tags', 'agy-canary,alert',
    '--body', alert.message,
  ]);

  // A second failure appends a distinct pending record instead of rewriting the log.
  const again = runCli(box, ['--mock-fail', '--status-file', box.statusFile, '--inbox-file', box.inboxFile]);
  assert.equal(again.status, 1);
  assert.match(again.stderr, /AGY_CANARY_FAIL error=simulated agy canary failure/);
  const both = pendingInbox(box.inboxFile);
  assert.equal(both.length, 2);
  assert.notEqual(both[0].id, both[1].id);
});

test('--mock-fail without inbox or board still writes status and exits 1', (t) => {
  const box = sandbox(t, 'mock-bare');
  const proc = runCli(box, ['--mock-fail', '--json', '--status-file', box.statusFile]);
  assert.equal(proc.status, 1);
  assert.equal(JSON.parse(readFileSync(box.statusFile, 'utf8')).ok, false);
  assert.ok(!existsSync(box.inboxFile));
});

test('failing chimera exit plus unreachable board CLI keeps the wake-inbox alert and exit 1', (t) => {
  const box = sandbox(t, 'chimera-fail');
  const bin = fakeChimera(box, {
    stdout: '{"ok":false,"capsule":"cap_fail_99","error":"RESOURCE_EXHAUSTED"}',
    exitCode: 75,
  });
  for (const board of [join(box.dir, 'no-such-board-cli.mjs'), (() => {
    const failing = join(box.dir, 'failing-board-cli.mjs');
    writeFileSync(failing, 'process.stderr.write("board offline\\n"); process.exit(1);\n');
    return failing;
  })()]) {
    rmSync(box.inboxFile, { force: true });
    const proc = runCli(box, [
      '--json',
      '--chimera-bin', bin,
      '--status-file', box.statusFile,
      '--inbox-file', box.inboxFile,
      '--board-cli', board,
    ]);

    assert.equal(proc.status, 1, proc.stderr);
    assert.match(proc.stderr, /board alert failed/);
    const written = JSON.parse(readFileSync(box.statusFile, 'utf8'));
    assert.equal(written.ok, false);
    assert.equal(written.capsule, 'cap_fail_99');
    assert.match(written.error, /chimera exited 75: RESOURCE_EXHAUSTED/);
    const alerts = pendingInbox(box.inboxFile);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].capsule, 'cap_fail_99');
    assert.match(alerts[0].message, /\(capsule: cap_fail_99\)$/);
  }
});

test('an unusable wake inbox still posts the board alert and exits 1', (t) => {
  const corrupt = sandbox(t, 'inbox-corrupt');
  const corruptBoard = recordingBoard(corrupt);
  runCli(corrupt, ['--dry-run', '--status-file', corrupt.statusFile]);
  writeFileSync(corrupt.inboxFile, '{"id":"partial"', { mode: 0o600 });
  const proc = runCli(corrupt, [
    '--mock-fail',
    '--status-file', corrupt.statusFile,
    '--inbox-file', corrupt.inboxFile,
    '--board-cli', corruptBoard,
  ]);
  assert.equal(proc.status, 1);
  assert.match(proc.stderr, /wake-inbox alert failed: incomplete inbox record/);
  assert.equal(readFileSync(corrupt.inboxFile, 'utf8'), '{"id":"partial"', 'corrupt inbox left untouched');
  assert.ok(existsSync(corrupt.boardArgsFile), 'board alert still attempted');

  const linked = sandbox(t, 'inbox-symlink');
  const target = join(linked.dir, 'elsewhere.jsonl');
  writeFileSync(target, '');
  runCli(linked, ['--dry-run', '--status-file', linked.statusFile]);
  symlinkSync(target, linked.inboxFile);
  const viaLink = runCli(linked, ['--mock-fail', '--status-file', linked.statusFile, '--inbox-file', linked.inboxFile]);
  assert.equal(viaLink.status, 1);
  assert.match(viaLink.stderr, /wake-inbox alert failed: ELOOP/);
  assert.equal(readFileSync(target, 'utf8'), '', 'O_NOFOLLOW refuses to write through a symlink');
});

test('an unwritable status file still alerts, prints JSON, and exits 1', (t) => {
  for (const mode of [['--dry-run'], ['--mock-fail', '--mock-error', 'agy quota exhausted']]) {
    const box = sandbox(t, 'status-dir');
    const board = recordingBoard(box);
    mkdirSync(box.statusFile, { recursive: true }); // the status path is a directory
    const proc = runCli(box, [
      ...mode,
      '--json',
      '--status-file', box.statusFile,
      '--inbox-file', box.inboxFile,
      '--board-cli', board,
    ]);

    assert.equal(proc.status, 1, `expected exit 1 for ${mode[0]}`);
    const printed = JSON.parse(proc.stdout.trim());
    assert.equal(printed.ok, false);
    assert.match(printed.statusWriteError, /^status file write failed: E[A-Z]+$/);
    assert.match(printed.error, /status file write failed/);
    if (mode[0] === '--mock-fail') assert.match(printed.error, /^agy quota exhausted; status file write failed/);
    assert.match(proc.stderr, /chimera-agy-canary: status file write failed/);
    assert.ok(statSync(box.statusFile).isDirectory(), 'status directory left in place');
    assert.deepEqual(
      readdirSync(join(box.dir, 'state')).filter((name) => name.endsWith('.tmp')),
      [],
      'temporary status file cleaned up',
    );

    const alerts = pendingInbox(box.inboxFile);
    assert.equal(alerts.length, 1, 'wake-inbox alert still written');
    assert.equal(alerts[0].error, printed.error);
    assert.equal(alerts[0].ts, printed.ts);
    const boardArgs = JSON.parse(readFileSync(box.boardArgsFile, 'utf8'));
    assert.equal(boardArgs.at(-1), alerts[0].message, 'board alert still posted');
  }
});

test('runCanary is usable as a library with an injected env', (t) => {
  const box = sandbox(t, 'library');
  const result = runCanary({
    dryRun: true,
    home: box.home,
    env: { CHIMERA_CANARY_STATUS_FILE: box.statusFile, CHIMERA_CANARY_PROFILE: 'lib' },
  });
  assert.equal(result.status.ok, true);
  assert.equal(result.statusFile, box.statusFile);
  assert.equal(result.settings.profile, 'lib');
  assert.equal(result.wakeAlert, null);
  assert.equal(result.boardAlert, null);
});

test('rejects unknown flags with usage exit 2', (t) => {
  const box = sandbox(t, 'usage');
  const proc = runCli(box, ['--no-such-flag']);
  assert.equal(proc.status, 2);
  assert.match(proc.stderr, /usage: chimera-agy-canary/);
});

// --- systemd units -------------------------------------------------------------------

const servicePath = join(unitDir, 'chimera-agy-canary.service');
const timerPath = join(unitDir, 'chimera-agy-canary.timer');

test('service unit declares the documented oneshot contract', () => {
  const service = readFileSync(servicePath, 'utf8');
  for (const line of [
    'Type=oneshot',
    'Slice=app.slice',
    'UMask=0077',
    'TimeoutStartSec=15min',
    'EnvironmentFile=%h/.config/chimera/chimera.env',
    'EnvironmentFile=-%h/.config/chimera/canary.env',
    'Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin',
    'ExecStart=/usr/bin/env node %h/.local/bin/chimera-agy-canary --json',
  ]) {
    assert.ok(service.split('\n').includes(line), `service is missing ${line}`);
  }
  assert.ok(!/^WorkingDirectory=%h$/m.test(service), 'the home directory is not a Git work tree');
  assert.match(service, /CHIMERA_CANARY_WORKDIR/, 'service documents the Git worktree setting');
});

test('timer unit fires every 6 hours at :15 UTC and catches up missed runs', () => {
  const timer = readFileSync(timerPath, 'utf8').split('\n');
  assert.ok(timer.includes('OnCalendar=*-*-* 00/6:15:00 UTC'));
  assert.ok(timer.includes('Persistent=true'));
  assert.ok(timer.includes('WantedBy=timers.target'));
});

// Lines systemd-analyze prints when it cannot reach a user manager (no D-Bus session, no
// XDG_RUNTIME_DIR). They describe the host, not the units.
const MANAGER_UNAVAILABLE =
  /Failed to (initialize manager|lookup RuntimeDirectory|bind private socket|connect to (bus|user manager))|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS/;

// Verifies units in --user scope when a user manager is reachable, otherwise in the
// system scope. Both perform the full unit-file parse; neither is skipped.
function systemdVerify(paths) {
  const attempts = [];
  for (const scope of [['--user'], []]) {
    const proc = spawnSync('systemd-analyze', [...scope, 'verify', '--man=no', ...paths], {
      encoding: 'utf8',
      env: { ...process.env, SYSTEMD_LOG_COLOR: '0' },
    });
    if (proc.error) throw proc.error;
    const lines = `${proc.stdout}${proc.stderr}`.split('\n').map((l) => l.trim()).filter(Boolean);
    const managerNoise = lines.filter((l) => MANAGER_UNAVAILABLE.test(l));
    attempts.push({ scope: scope[0] ?? '--system', status: proc.status, lines });
    if (scope.length && managerNoise.length) continue;
    return { scope: scope[0] ?? '--system', status: proc.status, diagnostics: lines, attempts };
  }
  return { scope: 'none', status: 1, diagnostics: ['no systemd-analyze scope usable'], attempts };
}

function hasSystemdAnalyze() {
  const probe = spawnSync('systemd-analyze', ['--version'], { encoding: 'utf8' });
  return !probe.error;
}

test('systemd-analyze verifies the service and timer with no diagnostics', (t) => {
  if (!hasSystemdAnalyze()) {
    t.skip('systemd-analyze not installed (non-systemd host)');
    return;
  }
  const calendar = spawnSync('systemd-analyze', ['calendar', '*-*-* 00/6:15:00 UTC'], { encoding: 'utf8' });
  assert.equal(calendar.status, 0, calendar.stderr);
  assert.match(calendar.stdout, /Normalized form: \*-\*-\* 00\/6:15:00 UTC/);

  const result = systemdVerify([servicePath, timerPath]);
  assert.equal(result.status, 0, JSON.stringify(result.attempts));
  assert.deepEqual(result.diagnostics, [], `systemd-analyze ${result.scope} verify reported problems`);
});

test('systemd-analyze verification is not vacuous: a malformed unit is reported', (t) => {
  if (!hasSystemdAnalyze()) {
    t.skip('systemd-analyze not installed (non-systemd host)');
    return;
  }
  const box = sandbox(t, 'systemd-bad');
  const bad = join(box.dir, 'chimera-agy-canary.service');
  writeFileSync(bad, readFileSync(servicePath, 'utf8').replace('Type=oneshot', 'Type=oneshot\nNotAKey=1'));
  const result = systemdVerify([bad]);
  assert.ok(result.diagnostics.some((l) => /NotAKey/.test(l)), JSON.stringify(result.attempts));
});
