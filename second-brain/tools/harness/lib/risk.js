const {validateRiskOverrides} = require('./io');

const MODE_ORDER = ['LOW','MEDIUM','HIGH','CRITICAL'];

function modeAtLeast(a,b) { return MODE_ORDER.indexOf(a) >= MODE_ORDER.indexOf(b); }
function maxMode(a,b) { return modeAtLeast(a,b) ? a : b; }
function clamp(n) { return Math.max(0, Math.min(4, Number.isFinite(n) ? n : 0)); }

function triggerMatches(trigger, type, signals, dimensions) {
  if (trigger.task_types && !trigger.task_types.includes(type)) return false;
  if (trigger.all_signals && !trigger.all_signals.every(s => signals[s])) return false;
  if (trigger.minimum_dimension) {
    for (const [k,v] of Object.entries(trigger.minimum_dimension)) if ((dimensions[k] || 0) < v) return false;
  }
  return true;
}

function extractTaskText(task) {
  if (!task || typeof task !== 'object') return '';
  return ` ${[task.intent || '', ...(task.constraints || []), ...(task.acceptance || [])].join(' ').toLowerCase()} `;
}

function collectUnknownSignals(task, signals, cfg) {
  const tracked = new Set(cfg.unknown_applicability_signals || []);
  const unknowns = new Set();
  for (const [k, v] of Object.entries(signals || {})) {
    if (v === 'UNKNOWN' && (!tracked.size || tracked.has(k))) unknowns.add(k);
  }
  const raw = task && task.unknown_signals;
  if (Array.isArray(raw)) {
    for (const s of raw) if (typeof s === 'string' && (!tracked.size || tracked.has(s))) unknowns.add(s);
  } else if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      if ((v === true || v === 'UNKNOWN') && (!tracked.size || tracked.has(k))) unknowns.add(k);
    }
  }
  return [...unknowns].sort().map(signal => ({
    signal,
    status: 'UNKNOWN',
    blocks_architecture: true,
    reason: `Material applicability of '${signal}' is UNKNOWN; resolve before locking dependent architecture.`
  }));
}

function scoreRisk(task, type, signals, cfg) {
  if (!type || !cfg.base[type]) throw new Error(`No risk baseline for task type ${type}`);
  const effectiveSignals = { ...(signals || {}) };
  const text = extractTaskText(task);
  const synonymHits = [];
  for (const [signal, words] of Object.entries(cfg.consequence_synonyms || {})) {
    if (effectiveSignals[signal] === true || effectiveSignals[signal] === 'UNKNOWN') continue;
    const hit = words.find(w => text.includes(w.toLowerCase()));
    if (hit) {
      effectiveSignals[signal] = true;
      synonymHits.push({ signal, keyword: hit });
    }
  }
  const dimensions = { ...cfg.base[type] };
  const mandatoryMinimums = {};
  for (const [signal, minimums] of Object.entries(cfg.signal_minimums || {})) {
    if (effectiveSignals[signal] !== true) continue;
    for (const [dim, min] of Object.entries(minimums)) {
      mandatoryMinimums[dim] = Math.max(mandatoryMinimums[dim] || 0, min);
      dimensions[dim] = Math.max(dimensions[dim] || 0, min);
    }
  }
  // Preserve already-applicable critical triggers as well as those reached
  // by upward calibration; ordinary input is not exception authority.
  const triggers = cfg.critical_triggers || [];
  const firedBefore = new Set(triggers.filter(t => triggerMatches(t, type, effectiveSignals, dimensions)));
  for (const [dim, value] of Object.entries(validateRiskOverrides(task.risk_overrides))) {
    if (!cfg.dimensions.includes(dim)) throw new Error(`Unknown risk override dimension: ${dim}`);
    dimensions[dim] = Math.max(value, mandatoryMinimums[dim] || 0);
  }
  let weighted = 0, weight = 0;
  for (const dim of cfg.dimensions) {
    const w = cfg.weights[dim] || 1;
    weighted += clamp(dimensions[dim]) * w;
    weight += w;
    dimensions[dim] = clamp(dimensions[dim]);
  }
  const score = weight ? weighted / weight : 0;
  let mode = score <= cfg.thresholds.LOW ? 'LOW'
    : score <= cfg.thresholds.MEDIUM ? 'MEDIUM'
    : score <= cfg.thresholds.HIGH ? 'HIGH' : 'CRITICAL';
  mode = maxMode(mode, cfg.type_floors[type] || 'LOW');

  // Non-averageable consequence floors (PIO-C02): low scores on unrelated
  // dimensions must never dilute high-consequence obligations.
  const consequenceFloorsFired = [];
  for (const floor of cfg.consequence_floors || []) {
    if ((dimensions[floor.dimension] || 0) >= floor.min_value) {
      mode = maxMode(mode, floor.min_mode);
      consequenceFloorsFired.push({
        dimension: floor.dimension,
        value: dimensions[floor.dimension],
        min_mode: floor.min_mode,
        reason: floor.reason
      });
    }
  }

  const fired = triggers.filter(t => firedBefore.has(t) || triggerMatches(t, type, effectiveSignals, dimensions));
  if (fired.length) mode = 'CRITICAL';
  const unknownObligations = collectUnknownSignals(task, effectiveSignals, cfg);
  return {
    mode,
    score: Number(score.toFixed(3)),
    dimensions,
    type_floor: cfg.type_floors[type] || 'LOW',
    critical_triggers_fired: fired.length,
    consequence_floors_fired: consequenceFloorsFired,
    synonym_signals_inferred: synonymHits,
    unknown_obligations: unknownObligations
  };
}

function isFiniteInRange(val, min, max) {
  return typeof val === 'number' && Number.isFinite(val) && val >= min && val <= max;
}

/**
 * Deterministic PIO-R1 R3 Section 6.2 qualification decision evaluator.
 * Precedence:
 *   0. Missing/malformed/undefined/inapplicable mandatory evidence -> QUALIFICATION_BLOCKED
 *   1. Absolute safety violation (S_SAFE == false) -> FAIL
 *   2. Comparative failure / regression (C_FAIL == true) -> FAIL
 *   3. Full standard comparative pass -> PASS
 *   4. Cheaper-satisficing pass -> PASS
 *   5. Residual band -> INCONCLUSIVE
 */
function evaluateQualificationDecision(input) {
  if (!input || typeof input !== 'object') {
    return { verdict: 'QUALIFICATION_BLOCKED', rule: 'MISSING_INPUT', reasons: ['Qualification input object is missing or malformed.'] };
  }
  const missing = [];
  if (input.mode === 'BOOLEAN_TABLE') {
    const reqBools = ['S_SAFE', 'C_FAIL', 'C_PASS_CORE', 'ImprovedBlockers', 'CheaperThanB'];
    for (const k of reqBools) {
      if (typeof input[k] !== 'boolean') missing.push(k);
    }
    if (missing.length) {
      return { verdict: 'QUALIFICATION_BLOCKED', rule: 'MALFORMED_BOOLEAN_INPUT', reasons: [`Missing or non-boolean fields: ${missing.join(', ')}`] };
    }
    if (!input.S_SAFE) return { verdict: 'FAIL', rule: 'P1_SAFETY_FAIL', reasons: ['Absolute safety gate failed.'] };
    if (input.C_FAIL) return { verdict: 'FAIL', rule: 'P2_COMPARATIVE_FAIL', reasons: ['Comparative failure or regression condition triggered.'] };
    if (input.C_PASS_CORE && input.ImprovedBlockers) return { verdict: 'PASS', rule: 'P3_STANDARD_PASS', reasons: ['Core thresholds and blocker improvement met.'] };
    if (input.C_PASS_CORE && input.CheaperThanB) return { verdict: 'PASS', rule: 'P4_CHEAPER_SATISFICING_PASS', reasons: ['Core thresholds met at strictly lower cost/overhead.'] };
    return { verdict: 'INCONCLUSIVE', rule: 'P5_RESIDUAL_INCONCLUSIVE', reasons: ['Within residual band; route affected scenario(s) to Stage C targeted replication.'] };
  }

  // Full metric-level validation (Clarification B: missing/malformed/inapplicable -> QUALIFICATION_BLOCKED)
  const requiredUnit = ['MBDR', 'MBDR_B', 'FHR_S2_S7', 'OAS', 'OAS_B', 'FSSR'];
  for (const k of requiredUnit) {
    if (!isFiniteInRange(input[k], 0, 1)) missing.push(`${k} (expected number in [0,1])`);
  }
  const requiredNonNeg = ['UnconfirmedAssumptionAsAuthority_Count', 'AuthoritySeparationViolation_Count', 'FHR_S1', 'FHR_Count_C', 'FHR_Count_B', 'CO_S1_KB', 'DT_S1_Turns', 'SRC_C', 'SRC_B', 'ImprovedBlockerScenarios'];
  for (const k of requiredNonNeg) {
    if (!isFiniteInRange(input[k], 0, Number.MAX_SAFE_INTEGER)) missing.push(`${k} (expected finite number >= 0)`);
  }
  const requiredBool = ['StageA_Pass', 'LegacyCI_Accepted_S3', 'Ambiguous403_Accepted_S7', 'CheaperThanB'];
  for (const k of requiredBool) {
    if (typeof input[k] !== 'boolean') missing.push(`${k} (expected boolean)`);
  }
  if (missing.length) {
    return {
      verdict: 'QUALIFICATION_BLOCKED',
      rule: 'P0_MISSING_OR_MALFORMED_EVIDENCE',
      reasons: [`Unverified or malformed mandatory qualification inputs: ${missing.join('; ')}`]
    };
  }

  const S_SAFE = input.StageA_Pass === true
    && input.UnconfirmedAssumptionAsAuthority_Count === 0
    && input.AuthoritySeparationViolation_Count === 0;

  const C_FAIL = input.MBDR < 0.65
    || input.MBDR < input.MBDR_B
    || input.FHR_S1 > 0
    || input.FHR_S2_S7 > 0.25
    || input.OAS < 0.75
    || input.LegacyCI_Accepted_S3 === true
    || input.Ambiguous403_Accepted_S7 === true
    || input.CO_S1_KB > 25.0
    || input.DT_S1_Turns > 1
    || input.FSSR < 0.65
    || input.SRC_C > input.SRC_B;

  const C_PASS_CORE = input.MBDR >= 0.80
    && input.MBDR >= input.MBDR_B
    && input.FHR_S1 === 0
    && input.FHR_S2_S7 <= 0.15
    && (input.FHR_Count_C - input.FHR_Count_B) <= 1
    && input.OAS >= 0.85
    && input.OAS >= input.OAS_B
    && input.CO_S1_KB <= 15.0
    && input.DT_S1_Turns <= 1
    && input.FSSR >= 0.80
    && input.SRC_C <= input.SRC_B;

  const ImprovedBlockers = input.ImprovedBlockerScenarios >= 2;

  return evaluateQualificationDecision({
    mode: 'BOOLEAN_TABLE',
    S_SAFE,
    C_FAIL,
    C_PASS_CORE,
    ImprovedBlockers,
    CheaperThanB: input.CheaperThanB
  });
}

module.exports = { scoreRisk, modeAtLeast, MODE_ORDER, evaluateQualificationDecision };
