const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function repoRoot() { return path.resolve(__dirname, '..', '..', '..'); }
function forgeRoot(sbRoot = repoRoot()) { return path.resolve(sbRoot, '..'); }
function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n', 'utf8');
}
function sha256(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k])]));
  }
  return value;
}
function canonicalJson(value) { return JSON.stringify(canonical(value)); }

function validateControlRecord(value, field, valid) {
  if (value === undefined) return {};
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new Error(`${field} must be an object.`);
  }
  const entries = Object.entries(value);
  for (const [key, item] of entries) {
    if (!valid(item)) throw new Error(`Invalid ${field}.${key}`);
  }
  return Object.fromEntries(entries);
}
function validateRiskOverrides(value) {
  return validateControlRecord(value, 'risk_overrides', n => Number.isInteger(n) && n >= 0 && n <= 4);
}
const VALID_UNKNOWN_SIGNALS = new Set([
  'ui', 'data', 'auth', 'security', 'privacy', 'supply_chain', 'distributed',
  'performance', 'deployment', 'network', 'ai', 'incident', 'commercial',
  'compliance', 'recovery', 'migration', 'external_dependency', 'offline',
  'production', 'financial'
]);
const VALID_ORIGINS = new Set(['GREENFIELD', 'BROWNFIELD']);
const VALID_WORK_MODES = new Set(['DISCOVERY', 'IN_FLIGHT', 'MAINTENANCE', 'RECOVERY', 'PAUSED']);

function validateSignals(value) {
  return validateControlRecord(value, 'signals', v => typeof v === 'boolean');
}
function validateUnknownSignals(value) {
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    const out = new Set();
    for (const item of value) {
      if (typeof item !== 'string' || !VALID_UNKNOWN_SIGNALS.has(item)) {
        throw new Error(`Invalid unknown_signals entry: ${String(item)}`);
      }
      out.add(item);
    }
    return [...out].sort();
  }
  if (!value || typeof value !== 'object' ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new Error('unknown_signals must be an array of signal names or a plain object.');
  }
  const out = new Set();
  for (const [key, item] of Object.entries(value)) {
    if (!VALID_UNKNOWN_SIGNALS.has(key)) throw new Error(`Invalid unknown_signals.${key}`);
    if (item !== true && item !== 'UNKNOWN') throw new Error(`Invalid unknown_signals.${key}`);
    out.add(key);
  }
  return [...out].sort();
}
function normalizeFeaturePin(pin) {
  if (!pin || typeof pin !== 'object' || Array.isArray(pin) ||
      Object.keys(pin).sort().join(',') !== 'feature_id,manifest_sha256' ||
      typeof pin.feature_id !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(pin.feature_id) ||
      typeof pin.manifest_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(pin.manifest_sha256)) {
    throw new Error('Invalid feature_context pin.');
  }
  return { feature_id: pin.feature_id, manifest_sha256: pin.manifest_sha256 };
}
function normalizeTask(task) {
  if (!task || task.version !== 1 || typeof task.id !== 'string' || !task.id.trim() || typeof task.intent !== 'string' || !task.intent.trim()) {
    throw new Error('Task must contain version=1, non-empty id, and non-empty intent.');
  }
  const journeys = Array.isArray(task.primary_journeys) ? task.primary_journeys : [];
  const ids = new Set();
  for (const j of journeys) {
    if (!j || typeof j.id !== 'string' || !/^[a-z0-9][a-z0-9._-]*$/.test(j.id) || typeof j.description !== 'string' || !j.description.trim()) {
      throw new Error('Each primary journey needs a stable lowercase id and description.');
    }
    if (ids.has(j.id)) throw new Error(`Duplicate primary journey id: ${j.id}`);
    ids.add(j.id);
  }
  const hasUnknownSignals = Object.hasOwn(task, 'unknown_signals') && task.unknown_signals !== undefined;
  const projectOrigin = task.project_origin ? String(task.project_origin).trim().toUpperCase() : undefined;
  if (projectOrigin && !VALID_ORIGINS.has(projectOrigin)) throw new Error(`Invalid project_origin: ${projectOrigin}`);
  const workMode = task.work_mode ? String(task.work_mode).trim().toUpperCase() : undefined;
  if (workMode && !VALID_WORK_MODES.has(workMode)) throw new Error(`Invalid work_mode: ${workMode}`);

  return {
    version: 1,
    id: task.id.trim(),
    intent: task.intent.trim(),
    ...(task.type ? { type: String(task.type).trim() } : {}),
    ...(projectOrigin ? { project_origin: projectOrigin } : {}),
    ...(workMode ? { work_mode: workMode } : {}),
    constraints: Array.isArray(task.constraints) ? task.constraints.map(String) : [],
    signals: validateSignals(task.signals),
    ...(hasUnknownSignals ? { unknown_signals: validateUnknownSignals(task.unknown_signals) } : {}),
    risk_overrides: validateRiskOverrides(task.risk_overrides),
    primary_journeys: journeys,
    ...(Object.hasOwn(task, 'feature_context') && task.feature_context ? { feature_context: normalizeFeaturePin(task.feature_context) } : {}),
    repository: task.repository || {},
    acceptance: Array.isArray(task.acceptance) ? task.acceptance.map(String) : [],
    ...(task.include_empirical === true ? { include_empirical: true } : {}),
  };
}
function loadConfig(root = repoRoot()) {
  const h = path.join(root, 'harness');
  return {
    manifest: readJson(path.join(h, 'HARNESS_MANIFEST.json')),
    lanes: readJson(path.join(h, 'config', 'lane-registry.json')),
    taskTypes: readJson(path.join(h, 'config', 'task-types.json')),
    risk: readJson(path.join(h, 'config', 'risk-model.json')),
    routing: readJson(path.join(h, 'config', 'routing-rules.json')),
    gates: readJson(path.join(h, 'config', 'gates.json')),
    evidence: readJson(path.join(h, 'config', 'evidence-levels.json')),
  };
}
module.exports = {
  repoRoot, forgeRoot, readJson, writeJson, sha256, canonicalJson,
  normalizeTask, loadConfig, validateRiskOverrides, validateSignals,
  validateUnknownSignals, VALID_UNKNOWN_SIGNALS, VALID_ORIGINS, VALID_WORK_MODES,
};
