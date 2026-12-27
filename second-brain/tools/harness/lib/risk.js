const { validateRiskOverrides, VALID_UNKNOWN_SIGNALS } = require('./io');

const MODE_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function modeAtLeast(a, b) { return MODE_ORDER.indexOf(a) >= MODE_ORDER.indexOf(b); }
function maxMode(a, b) { return modeAtLeast(a, b) ? a : b; }
function clamp(n) { return Math.max(0, Math.min(4, Number.isFinite(n) ? n : 0)); }

function triggerMatches(trigger, type, signals, dimensions) {
  if (trigger.task_types && !trigger.task_types.includes(type)) return false;
  if (trigger.all_signals && !trigger.all_signals.every(s => signals[s] === true)) return false;
  if (trigger.minimum_dimension) {
    for (const [k, v] of Object.entries(trigger.minimum_dimension)) {
      if ((dimensions[k] || 0) < v) return false;
    }
  }
  return true;
}

function extractTaskText(task) {
  if (!task || typeof task !== 'object') return '';
  return [task.intent || '', ...(task.constraints || []), ...(task.acceptance || [])].join('. ').toLowerCase();
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function matchSynonymWithNegation(text, keyword) {
  const kw = keyword.toLowerCase();
  const kwRe = new RegExp(`(?<![a-z0-9])${escapeRegex(kw)}(?![a-z0-9])`, 'i');
  const negRe = /\b(?:no|not|without|non|excluding|never|zero|neither|nor)\b/i;
  const clauses = text.split(/[,.;:()\n]+|\b(?:but|however|except)\b/i);
  let sawPositive = false;
  let sawNegated = false;
  for (const clause of clauses) {
    const m = kwRe.exec(clause);
    if (!m) continue;
    const prefix = clause.slice(0, m.index);
    if (negRe.test(prefix)) sawNegated = true;
    else sawPositive = true;
  }
  return { matched: sawPositive, negated: !sawPositive && sawNegated };
}

function reconcileSignals(task, baseSignals, cfg) {
  const effectiveSignals = { ...(baseSignals || {}) };
  const text = extractTaskText(task);
  const synonymHits = [];
  const negatedSynonyms = [];
  const applicabilityConflicts = [];

  for (const [signal, words] of Object.entries(cfg.consequence_synonyms || {})) {
    if (effectiveSignals[signal] === true) continue;
    for (const word of words) {
      const check = matchSynonymWithNegation(text, word);
      if (check.matched) {
        effectiveSignals[signal] = true;
        synonymHits.push({ signal, keyword: word });
        break;
      }
      if (check.negated) negatedSynonyms.push({ signal, keyword: word });
    }
  }

  const supportedUnknowns = new Set(
    Array.isArray(cfg.unknown_applicability_signals) && cfg.unknown_applicability_signals.length
      ? cfg.unknown_applicability_signals
      : [...VALID_UNKNOWN_SIGNALS]
  );
  const declaredUnknowns = new Set();
  for (const [k, v] of Object.entries(baseSignals || {})) {
    if (v === 'UNKNOWN') {
      if (!supportedUnknowns.has(k)) throw new Error(`Unsupported unknown_signals entry: ${k}`);
      declaredUnknowns.add(k);
    }
  }
  const rawUnknowns = task && task.unknown_signals;
  if (Array.isArray(rawUnknowns)) {
    for (const s of rawUnknowns) {
      if (!supportedUnknowns.has(s)) throw new Error(`Unsupported unknown_signals entry: ${s}`);
      declaredUnknowns.add(s);
    }
  } else if (rawUnknowns && typeof rawUnknowns === 'object') {
    for (const [k, v] of Object.entries(rawUnknowns)) {
      if ((v !== true && v !== 'UNKNOWN') || !supportedUnknowns.has(k)) throw new Error(`Invalid unknown_signals.${k}`);
      declaredUnknowns.add(k);
    }
  }

  for (const signal of [...declaredUnknowns].sort()) {
    if (effectiveSignals[signal] === true) {
      applicabilityConflicts.push({ signal, conflict: 'TRUE_VS_UNKNOWN', resolved: true });
      continue;
    }
    if (task && task.signals && task.signals[signal] === false) {
      applicabilityConflicts.push({ signal, conflict: 'EXPLICIT_FALSE_VS_UNKNOWN', resolved: 'UNKNOWN' });
    }
    effectiveSignals[signal] = 'UNKNOWN';
  }

  const unknownObligations = Object.keys(effectiveSignals)
    .filter(k => effectiveSignals[k] === 'UNKNOWN')
    .sort()
    .map(signal => ({
      signal,
      obligation: `Resolve unknown applicability for '${signal}' via observed source or bounded discovery before code lock.`,
    }));

  return { effectiveSignals, synonymHits, negatedSynonyms, applicabilityConflicts, unknownObligations };
}

function scoreRisk(task, type, baseSignals, cfg, options = {}) {
  const reconciled = options.reconciled || reconcileSignals(task, baseSignals, cfg);
  const signals = reconciled.effectiveSignals;
  const dims = {};
  for (const d of cfg.dimensions || []) dims[d] = 0;

  const mandatoryMinimums = {};
  const base = (cfg.base && cfg.base[type]) || {};
  for (const [k, v] of Object.entries(base)) {
    if (k in dims) {
      mandatoryMinimums[k] = Math.max(mandatoryMinimums[k] || 0, clamp(v));
      dims[k] = clamp(Math.max(dims[k], v));
    }
  }

  for (const [sig, mins] of Object.entries(cfg.signal_minimums || {})) {
    if (signals[sig] !== true && signals[sig] !== 'UNKNOWN') continue;
    for (const [k, v] of Object.entries(mins)) {
      if (k in dims) {
        mandatoryMinimums[k] = Math.max(mandatoryMinimums[k] || 0, clamp(v));
        dims[k] = clamp(Math.max(dims[k], v));
      }
    }
  }

  // Evaluate triggers before caller overrides so overrides can never suppress a pre-existing critical floor.
  const criticalTriggersBefore = (cfg.critical_triggers || []).filter(trig => triggerMatches(trig, type, signals, dims));

  const overrides = validateRiskOverrides(task && task.risk_overrides);
  for (const [k, v] of Object.entries(overrides)) {
    if (!(k in dims)) throw new Error(`Unknown risk override dimension: ${k}`);
    dims[k] = clamp(Math.max(v, mandatoryMinimums[k] || 0));
  }

  const weights = cfg.weights || {};
  let wSum = 0, wTotal = 0;
  for (const [k, v] of Object.entries(dims)) {
    const w = weights[k] ?? 1.0;
    wSum += v * w;
    wTotal += w;
  }
  const score = wTotal ? Number((wSum / wTotal).toFixed(2)) : 0;
  const peak = Object.values(dims).length ? Math.max(...Object.values(dims)) : 0;

  const th = cfg.thresholds || { LOW: 0.85, MEDIUM: 1.65, HIGH: 2.55, CRITICAL: 4.0 };
  let mode = 'LOW';
  if (score > th.HIGH) mode = 'CRITICAL';
  else if (score > th.MEDIUM) mode = 'HIGH';
  else if (score > th.LOW) mode = 'MEDIUM';

  if (cfg.type_floors && cfg.type_floors[type]) {
    mode = maxMode(mode, cfg.type_floors[type]);
  }

  const criticalTriggersFired = [];
  const seenTriggers = new Set();
  for (const trig of [...criticalTriggersBefore, ...(cfg.critical_triggers || [])]) {
    if (seenTriggers.has(trig)) continue;
    if (criticalTriggersBefore.includes(trig) || triggerMatches(trig, type, signals, dims)) {
      mode = 'CRITICAL';
      criticalTriggersFired.push(trig);
      seenTriggers.add(trig);
    }
  }

  // Graduated PIO Consequence Floors (always active, zero shadow flag)
  const consequenceFloorsFired = [];
  for (const floor of cfg.consequence_floors || []) {
    if (floor.dimension && (dims[floor.dimension] || 0) >= (floor.min_value || 3)) {
      mode = maxMode(mode, floor.min_mode || 'HIGH');
      consequenceFloorsFired.push({
        dimension: floor.dimension,
        value: dims[floor.dimension],
        min_mode: floor.min_mode || 'HIGH',
        reason: floor.reason || floor.dimension,
      });
    }
  }

  // Unknown applicability elevates LOW -> MEDIUM minimum
  if (reconciled.unknownObligations.length > 0 && mode === 'LOW') {
    mode = 'MEDIUM';
  }

  return {
    mode,
    score,
    peak,
    dimensions: dims,
    critical_triggers_fired: criticalTriggersFired,
    consequence_floors_fired: consequenceFloorsFired,
    synonym_hits: reconciled.synonymHits,
    unknown_obligations: reconciled.unknownObligations,
    applicability_conflicts: reconciled.applicabilityConflicts,
  };
}

module.exports = { scoreRisk, reconcileSignals, MODE_ORDER, modeAtLeast, maxMode };
