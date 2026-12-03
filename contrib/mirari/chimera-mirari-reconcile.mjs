#!/usr/bin/env node
// chimera-mirari-reconcile: auto-reconcile bridge from Mirari promises to Chimera lanes.
//
// Reads `mirari status --json`, `mirari diff [<base>] --json`, and (when present)
// `mirari gallery --json` in a Mirari-managed Git checkout, computes a deterministic
// worklist of promises needing reconciliation, and dispatches each (bounded by
// --max-promises) into `chimera lane`. Zero external dependencies; Node ESM stdlib only.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

export const CAPSULE_PATTERN = /^sha256:[a-f0-9]{64}$/;
export const INTENT_PATTERN = /^(folio|task):[a-f0-9]{64}$/;

export const DEFAULTS = Object.freeze({
  profile: 'default',
  lane: 'default-builder',
  repo: 'acme/example',
  mirariBin: 'mirari',
  chimeraBin: 'chimera',
  maxPromises: 5,
});

// CLI option name -> environment variable fallback.
export const ENV_VARS = Object.freeze({
  workdir: 'CHIMERA_MIRARI_WORKDIR',
  base: 'CHIMERA_MIRARI_BASE',
  profile: 'CHIMERA_MIRARI_PROFILE',
  lane: 'CHIMERA_MIRARI_LANE',
  repo: 'CHIMERA_MIRARI_REPO',
  config: 'CHIMERA_MIRARI_CONFIG',
  mirariBin: 'CHIMERA_MIRARI_BIN',
  chimeraBin: 'CHIMERA_MIRARI_CHIMERA_BIN',
  maxPromises: 'CHIMERA_MIRARI_MAX_PROMISES',
});

const MIRARI_TIMEOUT_MS = 60 * 1000;
const CHIMERA_TIMEOUT_MS = 20 * 60 * 1000;
const GIT_TIMEOUT_MS = 15 * 1000;

const REASON_PRIORITY = Object.freeze({
  failing: 0,
  stale: 1,
  unproved: 2,
  changed: 3,
});

export function defaultConfigPath(home = homedir()) {
  return join(home, '.config/chimera/chimera.yaml');
}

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

function resolvePath(value, home) {
  const expanded = expandHome(value, home);
  return expanded === undefined ? null : resolve(expanded);
}

function parseMaxPromises(raw) {
  if (raw === undefined || raw === null || raw === '') return DEFAULTS.maxPromises;
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < 1) {
      throw new Error(`--max-promises must be a positive integer (got ${raw})`);
    }
    return raw;
  }
  const text = String(raw).trim();
  if (!/^[1-9]\d*$/.test(text)) {
    throw new Error(`--max-promises must be a positive integer (got ${JSON.stringify(text)})`);
  }
  const parsed = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`--max-promises out of range (got ${JSON.stringify(text)})`);
  }
  return parsed;
}

function sanitizeOneLine(value, maxLen = 320) {
  return String(value ?? '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Precedence: explicit option (CLI flag) > CHIMERA_MIRARI_* env > default.
export function resolveSettings(options = {}, env = process.env, home = homedir(), cwd = process.cwd()) {
  const pick = (key) => firstSet(options[key], env[ENV_VARS[key]]);
  const rawBase = pick('base');
  const base = rawBase === undefined ? null : String(rawBase).trim();
  if (base !== null && base.startsWith('-')) {
    throw new Error(`--base must be a git revision, not a flag (got ${JSON.stringify(base)})`);
  }
  return {
    workdir: resolvePath(pick('workdir') ?? cwd, home),
    base,
    profile: String(pick('profile') ?? DEFAULTS.profile),
    lane: String(pick('lane') ?? DEFAULTS.lane),
    repo: String(pick('repo') ?? DEFAULTS.repo),
    config: resolvePath(pick('config') ?? defaultConfigPath(home), home),
    mirariBin: expandHome(pick('mirariBin'), home) ?? DEFAULTS.mirariBin,
    chimeraBin: expandHome(pick('chimeraBin'), home) ?? DEFAULTS.chimeraBin,
    maxPromises: parseMaxPromises(pick('maxPromises')),
    dryRun: Boolean(options.dryRun),
  };
}

function checkWorkdir(workdir) {
  if (!workdir) return 'workdir is required';
  try {
    if (statSync(workdir).isDirectory()) return null;
    return `workdir is not a directory: ${workdir}`;
  } catch (error) {
    return sanitizeOneLine(`workdir unusable (${workdir}): ${error.code || error.message}`);
  }
}

function parseJsonObject(stdout) {
  const raw = String(stdout ?? '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function parseChimeraOutput(stdout) {
  const raw = String(stdout ?? '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    const lines = raw
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.startsWith('{'));
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      try {
        const parsed = JSON.parse(lines[i]);
        if (isPlainObject(parsed)) return parsed;
      } catch {
        // continue scanning backwards for the final JSON object line
      }
    }
    return null;
  }
}

function buildPromiseGalleryContext(promiseId, galleryDoc) {
  if (!galleryDoc) return null;
  const screens = (galleryDoc.screens ?? [])
    .filter((entry) => isPlainObject(entry) && entry.promise === promiseId)
    .map((entry) => ({
      id: String(entry.id ?? ''),
      title: String(entry.title ?? ''),
      route: String(entry.route ?? ''),
      status: String(entry.status ?? ''),
      reason: String(entry.reason ?? ''),
      moved: Array.isArray(entry.moved) ? entry.moved.map(String) : [],
      defects: Array.isArray(entry.defects) ? entry.defects.map(String) : [],
    }));
  const stories = (galleryDoc.stories ?? [])
    .filter((entry) => isPlainObject(entry) && entry.promise === promiseId)
    .map((entry) => ({
      id: String(entry.id ?? ''),
      title: String(entry.title ?? ''),
      status: String(entry.status ?? ''),
      reason: String(entry.reason ?? ''),
      moved: Array.isArray(entry.moved) ? entry.moved.map(String) : [],
      defects: Array.isArray(entry.defects) ? entry.defects.map(String) : [],
    }));
  const summary = isPlainObject(galleryDoc.summary) ? { ...galleryDoc.summary } : null;
  const indexCurrent = Boolean(galleryDoc.index_current);
  return { screens, stories, summary, indexCurrent };
}

// Combines `mirari diff --json`, `mirari status --json`, and optional `mirari gallery --json`
// into a deterministic, deduplicated list of promises needing reconciliation.
export function parseWorklist(diffDoc, statusDoc = null, galleryDoc = null) {
  if (diffDoc !== null && diffDoc !== undefined) {
    if (!isPlainObject(diffDoc) || !Array.isArray(diffDoc.changes)) {
      throw new Error('invalid mirari diff JSON: expected object with changes array');
    }
    if (diffDoc.schema !== undefined && diffDoc.schema !== 'mirari.diff/v1') {
      throw new Error(`unsupported mirari diff schema: ${diffDoc.schema}`);
    }
  }
  if (statusDoc !== null && statusDoc !== undefined) {
    if (!isPlainObject(statusDoc) || !Array.isArray(statusDoc.units)) {
      throw new Error('invalid mirari status JSON: expected object with units array');
    }
    if (statusDoc.schema !== undefined && statusDoc.schema !== 'mirari.status/v1') {
      throw new Error(`unsupported mirari status schema: ${statusDoc.schema}`);
    }
  }
  if (galleryDoc !== null && galleryDoc !== undefined) {
    if (!isPlainObject(galleryDoc) || !Array.isArray(galleryDoc.screens) || !Array.isArray(galleryDoc.stories)) {
      throw new Error('invalid mirari gallery JSON: expected object with screens and stories arrays');
    }
    if (galleryDoc.schema !== undefined && galleryDoc.schema !== 'mirari.gallery-index/v1') {
      throw new Error(`unsupported mirari gallery schema: ${galleryDoc.schema}`);
    }
  }

  const diffById = new Map();
  for (const ch of diffDoc?.changes ?? []) {
    if (!isPlainObject(ch) || typeof ch.id !== 'string' || !ch.id.trim()) continue;
    diffById.set(ch.id, ch);
  }

  const knownStatusById = new Map();
  const itemsById = new Map();

  for (const unit of statusDoc?.units ?? []) {
    if (!isPlainObject(unit) || typeof unit.id !== 'string' || !unit.id.trim()) continue;
    const status = String(unit.status ?? '').trim();
    knownStatusById.set(unit.id, status);
    if (status !== 'failing' && status !== 'stale' && status !== 'unproved') continue;
    const diffEntry = diffById.get(unit.id) ?? null;
    itemsById.set(unit.id, {
      id: unit.id,
      kind: String(unit.kind ?? ''),
      title: String(unit.title ?? diffEntry?.title ?? unit.id),
      path: String(unit.path || `intent/${unit.id}.md`),
      reason: status,
      status,
      statusReason: String(unit.reason ?? ''),
      proof: String(unit.proof ?? ''),
      check: String(unit.check ?? ''),
      covers: String(unit.covers ?? ''),
      diffChange: diffEntry ? String(diffEntry.change ?? '') : null,
      diffFields: Array.isArray(diffEntry?.fields) ? diffEntry.fields.map(String) : [],
      diffMoved: Array.isArray(diffEntry?.moved) ? diffEntry.moved.map(String) : [],
      gallery: buildPromiseGalleryContext(unit.id, galleryDoc),
    });
  }

  for (const ch of diffDoc?.changes ?? []) {
    if (!isPlainObject(ch) || typeof ch.id !== 'string' || !ch.id.trim()) continue;
    const change = String(ch.change ?? '').trim();
    if (change === 'removed') continue;
    if (change !== 'added' && change !== 'modified' && change !== 'moved') continue;
    if (itemsById.has(ch.id)) continue;
    // Skip promises already verified as proved against current wording and covered code.
    if (knownStatusById.get(ch.id) === 'proved') continue;
    itemsById.set(ch.id, {
      id: ch.id,
      kind: ch.id.includes('/') ? ch.id.split('/')[0] : '',
      title: String(ch.title ?? ch.id),
      path: `intent/${ch.id}.md`,
      reason: 'changed',
      status: knownStatusById.get(ch.id) ?? 'changed',
      statusReason: '',
      proof: '',
      check: '',
      covers: '',
      diffChange: change,
      diffFields: Array.isArray(ch.fields) ? ch.fields.map(String) : [],
      diffMoved: Array.isArray(ch.moved) ? ch.moved.map(String) : [],
      gallery: buildPromiseGalleryContext(ch.id, galleryDoc),
    });
  }

  const items = [...itemsById.values()];
  items.sort((a, b) => {
    const prioDiff = (REASON_PRIORITY[a.reason] ?? 99) - (REASON_PRIORITY[b.reason] ?? 99);
    if (prioDiff !== 0) return prioDiff;
    const aTouched = a.diffChange ? 0 : 1;
    const bTouched = b.diffChange ? 0 : 1;
    if (aTouched !== bTouched) return aTouched - bTouched;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
  return items;
}

function formatGalleryFragment(gallery) {
  if (!gallery) return '';
  const parts = [];
  for (const screen of gallery.screens ?? []) {
    const detail = [];
    if (screen.moved?.length) detail.push(`moved=${screen.moved.join(',')}`);
    if (screen.defects?.length) detail.push(`defects=${screen.defects.join('; ')}`);
    const suffix = detail.length ? ` (${detail.join('; ')})` : '';
    parts.push(`screen:${screen.id}=${screen.status}${suffix}`);
  }
  for (const story of gallery.stories ?? []) {
    const detail = [];
    if (story.moved?.length) detail.push(`moved=${story.moved.join(',')}`);
    if (story.defects?.length) detail.push(`defects=${story.defects.join('; ')}`);
    const suffix = detail.length ? ` (${detail.join('; ')})` : '';
    parts.push(`story:${story.id}=${story.status}${suffix}`);
  }
  if (parts.length === 0 && gallery.summary) {
    const s = gallery.summary;
    parts.push(
      `screens=${s.screen_count ?? 0} stories=${s.story_count ?? 0} ` +
        `fresh=${s.fresh ?? 0} stale=${s.stale ?? 0} invalid=${s.invalid ?? 0} missing=${s.missing ?? 0}`,
    );
  }
  parts.push(`index_current=${gallery.indexCurrent ? 'true' : 'false'}`);
  return `Gallery: ${parts.join('; ')}.`;
}

export function buildPromiseBrief(item) {
  const parts = [];
  const path = item.path || `intent/${item.id}.md`;
  parts.push(`Reconcile Mirari promise ${item.id} (${path}).`);

  const reasonExtras = [];
  if (item.diffChange) {
    if (item.diffFields?.length) {
      reasonExtras.push(`${item.diffChange}: ${item.diffFields.join(', ')}`);
    } else if (item.diffMoved?.length) {
      reasonExtras.push(`${item.diffChange}: ${item.diffMoved.join(', ')}`);
    } else {
      reasonExtras.push(item.diffChange);
    }
  }
  if (item.statusReason) reasonExtras.push(item.statusReason);
  const reasonLine = reasonExtras.length
    ? `Reason: ${item.reason} (${reasonExtras.join('; ')}).`
    : `Reason: ${item.reason}.`;
  parts.push(reasonLine);

  if (item.title && item.title !== item.id) parts.push(`Title: ${item.title}.`);
  if (item.proof) parts.push(`Proof tier: ${item.proof}.`);
  if (item.covers) parts.push(`Covers: ${item.covers}.`);
  if (item.check) parts.push(`Check: ${item.check}.`);

  const galleryFragment = formatGalleryFragment(item.gallery);
  if (galleryFragment) parts.push(galleryFragment);

  const verifyCommands = [
    item.proof === 'canary'
      ? `mirari record ${item.id} --release <name> --served-sha <sha>`
      : `mirari record ${item.id}`,
  ];
  if (item.gallery) {
    if (!item.gallery.indexCurrent) verifyCommands.push('mirari gallery render');
    verifyCommands.push('mirari gallery check');
  }
  parts.push(`Verify with: ${verifyCommands.join(' && ')}.`);
  return sanitizeOneLine(parts.join(' '), 2000);
}

export function buildChimeraArgs(configPath, { profile, lane, intent, repo, brief } = {}) {
  return [
    '--config', configPath,
    '--profile', profile ?? DEFAULTS.profile,
    'lane',
    '--lane', lane ?? DEFAULTS.lane,
    '--intent', intent ?? 'folio',
    '--repo', repo ?? DEFAULTS.repo,
    '--brief', brief ?? '',
    '--json',
  ];
}

function isFolioPath(path) {
  return path === 'PRODUCT.md' || path === 'DESIGN.md' || path.startsWith('folio/assets/');
}

// Computes the canonical Chimera folio:<sha256> Intent ID matching pkg/gitx.FolioIntent
// when Folio files exist at HEAD, or falls back deterministically to SHA-256 of the repo seed.
export function computeFolioIntent(workdir, fallbackSeed = 'mirari-reconcile', env = process.env) {
  const proc = spawnSync('git', ['ls-tree', '-r', '-z', 'HEAD'], {
    cwd: workdir,
    encoding: 'utf8',
    timeout: GIT_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    env,
  });
  if (!proc.error && proc.status === 0 && proc.stdout) {
    const entries = [];
    for (const record of proc.stdout.split('\0')) {
      if (!record) continue;
      const tab = record.indexOf('\t');
      if (tab < 0) continue;
      const meta = record.slice(0, tab).trim().split(/\s+/);
      const path = record.slice(tab + 1);
      if (meta.length !== 3 || meta[1] !== 'blob' || !isFolioPath(path)) continue;
      entries.push({ path, sha: meta[2] });
    }
    if (entries.length > 0) {
      entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
      const hash = createHash('sha256');
      for (const entry of entries) {
        hash.update(`${entry.path}\0${entry.sha}\n`);
      }
      return `folio:${hash.digest('hex')}`;
    }
  }
  const digest = createHash('sha256').update(String(fallbackSeed || 'mirari-reconcile')).digest('hex');
  return `folio:${digest}`;
}

function runMirariCommand(mirariBin, args, { workdir, env, timeoutMs, allowedStatuses = [0] }) {
  const proc = spawnSync(mirariBin, args, {
    cwd: workdir,
    encoding: 'utf8',
    timeout: timeoutMs ?? MIRARI_TIMEOUT_MS,
    killSignal: 'SIGKILL',
    env,
  });
  if (proc.error) {
    return {
      ok: false,
      doc: null,
      error: sanitizeOneLine(`mirari ${args[0]} spawn failed: ${proc.error.code || proc.error.message}`),
    };
  }
  if (!allowedStatuses.includes(proc.status)) {
    const exit = proc.status ?? `signal ${proc.signal ?? 'unknown'}`;
    const detail = proc.stderr || proc.stdout || `exit code ${exit}`;
    return {
      ok: false,
      doc: null,
      error: sanitizeOneLine(`mirari ${args[0]} exited ${exit}: ${detail}`),
    };
  }
  const doc = parseJsonObject(proc.stdout);
  if (!doc) {
    return {
      ok: false,
      doc: null,
      error: sanitizeOneLine(`mirari ${args[0]} returned invalid JSON`),
    };
  }
  return { ok: true, doc, error: null };
}

function extractCapsule(parsed) {
  if (!isPlainObject(parsed)) return null;
  const candidate = parsed.capsule ?? parsed.capsule_id ?? parsed.capsuleId ?? null;
  return typeof candidate === 'string' && candidate.trim() ? candidate.trim() : null;
}

export function evaluateChimeraDispatch(proc) {
  if (proc.error) {
    return {
      ok: false,
      capsule: null,
      error: sanitizeOneLine(`chimera spawn failed: ${proc.error.code || proc.error.message}`),
    };
  }
  const parsed = parseChimeraOutput(proc.stdout);
  const capsule = extractCapsule(parsed);
  if (proc.status !== 0) {
    const exit = proc.status ?? `signal ${proc.signal ?? 'unknown'}`;
    const detail = parsed?.error || parsed?.message || proc.stderr || proc.stdout || `exit code ${exit}`;
    return {
      ok: false,
      capsule,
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
  if (parsed.pass !== true) {
    const passState = parsed.pass === undefined ? 'missing' : JSON.stringify(parsed.pass);
    const detail = parsed.error || parsed.message || `pass=${passState}`;
    return {
      ok: false,
      capsule,
      error: sanitizeOneLine(`chimera lane failed (pass !== true): ${detail}`),
    };
  }
  if (parsed.error) {
    return {
      ok: false,
      capsule,
      error: sanitizeOneLine(`chimera lane reported error: ${parsed.error}`),
    };
  }
  return { ok: true, capsule, error: null };
}

export function runMirariReconcile(options = {}) {
  const env = options.env ?? process.env;
  const home = options.home ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  let settings;
  try {
    settings = resolveSettings(options, env, home, cwd);
  } catch (error) {
    return {
      ok: false,
      workdir: options.workdir ?? cwd,
      worklist_count: 0,
      dispatched: 0,
      results: [],
      error: sanitizeOneLine(error.message),
      usageError: true,
    };
  }

  const workdirError = checkWorkdir(settings.workdir);
  if (workdirError) {
    return {
      ok: false,
      workdir: settings.workdir,
      worklist_count: 0,
      dispatched: 0,
      results: [],
      error: workdirError,
    };
  }

  const mirariTimeoutMs = options.mirariTimeoutMs ?? MIRARI_TIMEOUT_MS;
  const statusRes = runMirariCommand(settings.mirariBin, ['status', '--json'], {
    workdir: settings.workdir,
    env,
    timeoutMs: mirariTimeoutMs,
    allowedStatuses: [0],
  });
  if (!statusRes.ok) {
    return {
      ok: false,
      workdir: settings.workdir,
      worklist_count: 0,
      dispatched: 0,
      results: [],
      error: statusRes.error,
    };
  }

  const diffArgs = settings.base ? ['diff', settings.base, '--json'] : ['diff', '--json'];
  // Mirari diff exits 0 when unchanged and 1 when any promise changed; exit 2 is an error.
  const diffRes = runMirariCommand(settings.mirariBin, diffArgs, {
    workdir: settings.workdir,
    env,
    timeoutMs: mirariTimeoutMs,
    allowedStatuses: [0, 1],
  });
  if (!diffRes.ok) {
    return {
      ok: false,
      workdir: settings.workdir,
      worklist_count: 0,
      dispatched: 0,
      results: [],
      error: diffRes.error,
    };
  }

  let galleryDoc = null;
  const galleryManifestPath = join(settings.workdir, 'gallery', 'manifest.json');
  if (existsSync(galleryManifestPath)) {
    const galleryRes = runMirariCommand(settings.mirariBin, ['gallery', '--json'], {
      workdir: settings.workdir,
      env,
      timeoutMs: mirariTimeoutMs,
      allowedStatuses: [0],
    });
    if (!galleryRes.ok) {
      return {
        ok: false,
        workdir: settings.workdir,
        worklist_count: 0,
        dispatched: 0,
        results: [],
        error: galleryRes.error,
      };
    }
    galleryDoc = galleryRes.doc;
  }

  let worklist;
  try {
    worklist = parseWorklist(diffRes.doc, statusRes.doc, galleryDoc);
  } catch (error) {
    return {
      ok: false,
      workdir: settings.workdir,
      worklist_count: 0,
      dispatched: 0,
      results: [],
      error: sanitizeOneLine(error.message),
    };
  }

  if (worklist.length === 0) {
    return {
      ok: true,
      workdir: settings.workdir,
      worklist_count: 0,
      dispatched: 0,
      results: [],
    };
  }

  const fallbackSeed =
    statusRes.doc.commit || diffRes.doc.commit || statusRes.doc.tree || diffRes.doc.tree || 'mirari-reconcile';
  const intent = computeFolioIntent(settings.workdir, fallbackSeed, env);
  const batch = worklist.slice(0, settings.maxPromises);

  if (settings.dryRun) {
    const results = batch.map((item) => {
      const brief = buildPromiseBrief(item);
      const args = buildChimeraArgs(settings.config, {
        profile: settings.profile,
        lane: settings.lane,
        intent,
        repo: settings.repo,
        brief,
      });
      return {
        promise: item.id,
        reason: item.reason,
        status: 'dry-run',
        capsule: null,
        error: null,
        command: [settings.chimeraBin, ...args],
        brief,
      };
    });
    return {
      ok: true,
      workdir: settings.workdir,
      worklist_count: worklist.length,
      dispatched: 0,
      results,
    };
  }

  const chimeraTimeoutMs = options.chimeraTimeoutMs ?? CHIMERA_TIMEOUT_MS;
  const results = [];
  let allPassed = true;

  for (const item of batch) {
    const brief = buildPromiseBrief(item);
    const args = buildChimeraArgs(settings.config, {
      profile: settings.profile,
      lane: settings.lane,
      intent,
      repo: settings.repo,
      brief,
    });
    const proc = spawnSync(settings.chimeraBin, args, {
      cwd: settings.workdir,
      encoding: 'utf8',
      timeout: chimeraTimeoutMs,
      killSignal: 'SIGKILL',
      env,
    });
    const outcome = evaluateChimeraDispatch(proc);
    if (!outcome.ok) allPassed = false;
    results.push({
      promise: item.id,
      reason: item.reason,
      status: outcome.ok ? 'ok' : 'failed',
      capsule: outcome.capsule,
      error: outcome.error,
    });
  }

  return {
    ok: allPassed,
    workdir: settings.workdir,
    worklist_count: worklist.length,
    dispatched: results.length,
    results,
  };
}

const USAGE = `usage: chimera-mirari-reconcile [--workdir DIR] [--base REV] [--profile NAME]
  [--lane NAME] [--repo OWNER/NAME] [--config PATH] [--mirari-bin PATH]
  [--chimera-bin PATH] [--max-promises N] [--dry-run] [--json]
Every value flag falls back to a CHIMERA_MIRARI_* environment variable; see README.md.
`;

export function main(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env, cwd = process.cwd() } = {}) {
  let values;
  try {
    ({ values } = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        help: { type: 'boolean', short: 'h', default: false },
        workdir: { type: 'string' },
        base: { type: 'string' },
        profile: { type: 'string' },
        lane: { type: 'string' },
        repo: { type: 'string' },
        config: { type: 'string' },
        'mirari-bin': { type: 'string' },
        'chimera-bin': { type: 'string' },
        'max-promises': { type: 'string' },
        'dry-run': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
      },
    }));
  } catch (error) {
    stderr.write(`chimera-mirari-reconcile: ${error.message}\n${USAGE}`);
    return 2;
  }

  if (values.help) {
    stdout.write(USAGE);
    return 0;
  }

  const summary = runMirariReconcile({
    env,
    cwd,
    workdir: values.workdir,
    base: values.base,
    profile: values.profile,
    lane: values.lane,
    repo: values.repo,
    config: values.config,
    mirariBin: values['mirari-bin'],
    chimeraBin: values['chimera-bin'],
    maxPromises: values['max-promises'],
    dryRun: values['dry-run'],
  });

  if (summary.usageError) {
    stderr.write(`chimera-mirari-reconcile: ${summary.error}\n${USAGE}`);
    return 2;
  }

  if (values.json) {
    const payload = {
      ok: summary.ok,
      workdir: summary.workdir,
      worklist_count: summary.worklist_count,
      dispatched: summary.dispatched,
      results: summary.results,
      ...(summary.error ? { error: summary.error } : {}),
    };
    stdout.write(`${JSON.stringify(payload)}\n`);
  } else if (summary.error) {
    stderr.write(`chimera-mirari-reconcile: ${summary.error}\n`);
  } else if (summary.worklist_count === 0) {
    stdout.write(`mirari reconcile: clean (0 promises to reconcile)\n`);
  } else {
    for (const row of summary.results) {
      if (row.status === 'dry-run') {
        stdout.write(`DRY_RUN  ${row.reason.padEnd(8)}  ${row.promise}\n`);
      } else if (row.status === 'ok') {
        stdout.write(`OK       ${row.reason.padEnd(8)}  ${row.promise}  capsule=${row.capsule ?? 'none'}\n`);
      } else {
        stderr.write(`FAIL     ${row.reason.padEnd(8)}  ${row.promise}  error=${row.error}\n`);
      }
    }
    stdout.write(
      `mirari reconcile: ${summary.ok ? 'ok' : 'failed'} worklist=${summary.worklist_count} dispatched=${summary.dispatched}\n`,
    );
  }

  return summary.ok ? 0 : 1;
}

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
