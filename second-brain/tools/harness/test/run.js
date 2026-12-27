#!/usr/bin/env node
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { doctor, intake, bootstrapTask, evaluateTask } = require('../lib/runtime');
const { compileContext } = require('../lib/context');
const { intakeTask } = require('../lib/intake');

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

test('evaluateTask enforces blocking gates honestly and forwards throughStage to routing', () => {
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
  assert.strictEqual(r.route.evaluated_stage, 'PRE_DELIVERY');
});

test('risk_overrides cannot lower base or signal floors or bypass CRITICAL/HIGH safety floors', () => {
  const secProd = intake({
    id: 'test-risk-floor-critical-override',
    intent: 'Patch production security vulnerability in authentication middleware',
    type: 'BUG_FIX',
    signals: { production: true, security: true },
    risk_overrides: { blast_radius: 0, authentication_impact: 0, data_sensitivity: 0 },
  }, { root: sbRoot, forgeRoot });
  assert.strictEqual(secProd.risk.mode, 'CRITICAL');
  assert.ok(secProd.risk.dimensions.blast_radius >= 3);
  assert.ok(secProd.risk.dimensions.authentication_impact >= 3);
  assert.ok(secProd.risk.dimensions.data_sensitivity >= 2);

  const fin = intake({
    id: 'test-risk-floor-financial-override',
    intent: 'Update cashier payment settlement ledger calculation',
    type: 'BUG_FIX',
    risk_overrides: { financial_impact: 0 },
  }, { root: sbRoot, forgeRoot });
  assert.ok(['HIGH', 'CRITICAL'].includes(fin.risk.mode), `Expected HIGH/CRITICAL, got ${fin.risk.mode}`);
  assert.ok(fin.risk.dimensions.financial_impact >= 3);

  const dbBase = intake({
    id: 'test-risk-floor-database-base-override',
    intent: 'Alter column nullability on orders table',
    type: 'DATABASE_CHANGE',
    risk_overrides: { migration_risk: 0, reversibility: 0, blast_radius: 0 },
  }, { root: sbRoot, forgeRoot });
  assert.ok(['HIGH', 'CRITICAL'].includes(dbBase.risk.mode));
  assert.ok(dbBase.risk.dimensions.migration_risk >= 4);
  assert.ok(dbBase.risk.consequence_floors_fired.some(f => f.dimension === 'migration_risk'));

  assert.throws(() => intake({
    id: 'test-risk-floor-unknown-dimension',
    intent: 'Fix label typo',
    type: 'BUG_FIX',
    risk_overrides: { nonexistent_dimension: 2 },
  }, { root: sbRoot, forgeRoot }), /Unknown risk override dimension/);
});

test('caller signals cannot suppress inferred protected safety signals and malformed scalars fail closed', () => {
  const suppressed = intake({
    id: 'test-protected-signals-suppression',
    intent: 'Modify production database payment authorization and billing ledger',
    type: 'BUG_FIX',
    signals: { security: false, production: false, financial: false, auth: false, data: false },
  }, { root: sbRoot, forgeRoot });
  assert.strictEqual(suppressed.signals.production, true);
  assert.strictEqual(suppressed.signals.financial, true);
  assert.strictEqual(suppressed.signals.auth, true);
  assert.strictEqual(suppressed.signals.data, true);
  assert.strictEqual(suppressed.signals.security, true);
  assert.strictEqual(suppressed.risk.mode, 'CRITICAL');

  for (const bad of [0, 'invalid', null, ['security']]) {
    assert.throws(() => intakeTask({ intent: 'Fix button text', signals: bad }), /signals must be an object/);
    assert.throws(() => intakeTask({ intent: 'Fix button text', risk_overrides: bad }), /risk_overrides must be an object/);
  }
  assert.throws(() => intakeTask({ intent: 'Fix button text', repository: 'not-an-object' }), /repository must be an object/);
});

test('FCI-M01: compileContext fails closed on missing/overflowing required seeds and exposes optional byte omission', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-fci-m01-'));
  try {
    fs.writeFileSync(path.join(dir, 'root.md'), '# Root\nSee [[big-optional]] and [[small-optional]].\n');
    fs.writeFileSync(path.join(dir, 'big-optional.md'), '# Big\n' + 'X'.repeat(500));
    fs.writeFileSync(path.join(dir, 'small-optional.md'), '# Small\nok\n');

    const baseManifest = {
      context: {
        ignored_directories: [],
        max_documents: 10,
        max_bytes: 300,
        default_link_depth: { LOW: 1, MEDIUM: 1, HIGH: 1, CRITICAL: 1 },
      },
    };
    const missing = compileContext(dir, { rigor_mode: 'LOW', control_roots: ['missing.md'], lanes: [] }, baseManifest);
    assert.strictEqual(missing.status, 'BLOCKED');
    assert.strictEqual(missing.truncated, false);
    assert.strictEqual(missing.document_count, 0);
    assert.deepStrictEqual(missing.required_not_loaded, ['missing.md']);

    const tinyOverflow = compileContext(dir, { rigor_mode: 'LOW', control_roots: ['root.md'], lanes: [] }, {
      context: { ...baseManifest.context, max_bytes: 10 },
    });
    assert.strictEqual(tinyOverflow.status, 'BLOCKED');
    assert.strictEqual(tinyOverflow.truncated, true);
    assert.deepStrictEqual(tinyOverflow.required_not_loaded, ['root.md']);

    const resolved = compileContext(dir, { rigor_mode: 'LOW', control_roots: ['root.md'], lanes: [] }, baseManifest);
    assert.strictEqual(resolved.status, 'RESOLVED');
    assert.strictEqual(resolved.truncated, true);
    assert.ok(resolved.documents.some(d => d.path === 'root.md'));
    assert.ok(resolved.documents.some(d => d.path === 'small-optional.md'));
    assert.ok(resolved.omitted_optional.some(o => o.path === 'big-optional.md' && o.reason === 'BYTE_BUDGET'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

console.log('ALL CORE HARNESS TESTS PASSED');
