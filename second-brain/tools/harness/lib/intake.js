const { sha256, validateSignals, validateRiskOverrides } = require('./io');

function validateRepository(value) {
  if (value === undefined) return {};
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new Error('repository must be an object.');
  }
  return value;
}

function intakeTask(input) {
  if (typeof input === 'string') input = { intent: input };
  if (!input || typeof input.intent !== 'string' || !input.intent.trim()) {
    throw new Error('intake requires non-empty intent');
  }
  const intent = input.intent.trim();
  const task = {
    version: 1,
    id: (input.id && String(input.id).trim()) || `task-${sha256(intent).slice(0, 12)}`,
    intent,
    constraints: Array.isArray(input.constraints) ? input.constraints.map(String) : [],
    signals: validateSignals(input.signals),
    risk_overrides: validateRiskOverrides(input.risk_overrides),
    primary_journeys: Array.isArray(input.primary_journeys) ? input.primary_journeys : [],
    repository: validateRepository(input.repository),
    acceptance: Array.isArray(input.acceptance) ? input.acceptance.map(String) : [],
  };
  if (input.type) task.type = String(input.type).trim();
  if (input.project_origin) task.project_origin = input.project_origin;
  if (input.work_mode) task.work_mode = input.work_mode;
  if (input.unknown_signals !== undefined) task.unknown_signals = input.unknown_signals;
  if (input.feature_context !== undefined) task.feature_context = input.feature_context;
  if (input.include_empirical === true) task.include_empirical = true;
  return task;
}

module.exports = { intakeTask };
