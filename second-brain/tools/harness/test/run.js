#!/usr/bin/env node
const assert = require('assert');
const path = require('path');
const { doctor, intake, bootstrapTask, evaluateTask } = require('../lib/runtime');

function test(name, fn) {
  fn();
  console.log(`PASS ${name}`);
}

const sbRoot = path.resolve(__dirname, '..', '..', '..');
const forgeRoot = path.resolve(sbRoot, '..');

test('doctor passes cleanly in Git-only mode with zero Notion dependency', () => {
  const r = doctor(sbRoot);
  assert.strictEqual(r.verdict, 'PASS', JSON.stringify(r.errors));
  assert.strictEqual(r.semantic_provider.provider, 'GIT');
  assert.strictEqual(r.errors.length, 0);
});

test('graduated PIO consequence floors elevate financial+UI feature to HIGH and activate frontend standard', () => {
  const r = intake({
    id: 'test-fin-ui',
    intent: 'Build cashier payment reporting dashboard with tender reconciliation and invoice ledger',
    project_origin: 'BROWNFIELD',
    work_mode: 'IN_FLIGHT',
    signals: { ui: true, financial: true },
  }, { root: sbRoot, forgeRoot });
  assert.strictEqual(r.stop, false);
  assert.ok(['HIGH', 'CRITICAL'].includes(r.risk.mode), `Expected HIGH/CRITICAL, got ${r.risk.mode}`);
  assert.ok(r.risk.consequence_floors_fired.length >= 1, 'Expected financial consequence floor to fire');
  assert.ok(r.route.profiles.includes('profiles/frontend_web.json'));
  assert.ok(r.route.profiles.includes('profiles/high_integrity.json'));
  assert.strictEqual(r.route.frontend_activation.file, 'standards/frontend/activation.json');
  assert.ok(r.route.frontend_activation.required_domains.includes('evidence'));
  assert.strictEqual(r.route.empirical_excluded, true);
});

test('LOW bug fix gets proportional narrowing and stays within 16KB budget', () => {
  const r = bootstrapTask({
    version: 1,
    id: 'test-low-fix',
    intent: 'Fix typo in button label formatting',
    type: 'BUG_FIX',
  }, { root: sbRoot, forgeRoot, writeArtifacts: false });
  assert.strictEqual(r.risk.mode, 'LOW');
  assert.strictEqual(r.route.proportional_narrowed, true);
  assert.strictEqual(r.context.status, 'RESOLVED');
  assert.ok(r.context.compacted_bytes <= 16384, `Compacted bytes ${r.context.compacted_bytes} exceeded 16384`);
});

test('ordinary repository.path task succeeds without FCI deadlock (opt-in FCI)', () => {
  const r = bootstrapTask({
    version: 1,
    id: 'test-repo-optin',
    intent: 'Refactor internal helper utility',
    type: 'REFACTOR',
    repository: { path: forgeRoot },
  }, { root: sbRoot, forgeRoot, writeArtifacts: false });
  assert.strictEqual(r.context.status, 'RESOLVED');
  assert.strictEqual(r.target_repository.status, 'RESOLVED');
});

test('unknown_signals elevate LOW to MEDIUM and record unknown_obligations', () => {
  const r = intake({
    id: 'test-unknown',
    intent: 'Adjust report formatting utility',
    type: 'BUG_FIX',
    unknown_signals: ['migration'],
  }, { root: sbRoot, forgeRoot });
  assert.ok(['MEDIUM', 'HIGH', 'CRITICAL'].includes(r.risk.mode));
  assert.strictEqual(r.risk.unknown_obligations.length, 1);
  assert.strictEqual(r.risk.unknown_obligations[0].signal, 'migration');
});

test('evaluateTask enforces blocking gates honestly', () => {
  const r = evaluateTask({
    version: 1,
    id: 'test-eval',
    intent: 'Implement invoice tax calculation',
    type: 'EXISTING_SYSTEM_FEATURE',
    signals: { financial: true },
    primary_journeys: [{ id: 'calc-tax', description: 'Compute exact invoice tax' }],
  }, { version: 1, claims: {} }, { root: sbRoot, forgeRoot, throughStage: 'PRE_DELIVERY' });
  assert.strictEqual(r.verdict, 'BLOCK');
  assert.ok(r.blocking_failures > 0);
});

console.log('ALL CORE HARNESS TESTS PASSED');
