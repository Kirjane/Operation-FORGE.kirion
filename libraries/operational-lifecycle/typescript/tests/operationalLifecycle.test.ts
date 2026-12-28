import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertBlindBarrierRespected,
  canPerformAction,
  deriveCounterViewModel,
  getBlockedOperationReason,
  resolveCloseWorkflowStep,
  type LifecycleSnapshot,
  type PosShiftAction,
  type PosShiftProjectionDto,
  type PosShiftState,
} from '../src/operationalLifecycle.ts';

function makeSnapshot(
  overrides: Partial<LifecycleSnapshot<PosShiftState, PosShiftAction, PosShiftProjectionDto>> = {},
  dataOverrides: Partial<PosShiftProjectionDto> = {},
): LifecycleSnapshot<PosShiftState, PosShiftAction, PosShiftProjectionDto> {
  return {
    lifecycleId: 'pos_shift_cash_lifecycle',
    currentState: 'CLOSED',
    stateLabel: 'Register Closed',
    operationalSurface: 'LOCKED',
    blindPhase: false,
    allowedActions: ['OPEN_SHIFT'],
    blockedOperations: {
      CREATE_ORDER: 'Counter is locked because no shift is active.',
      RECORD_PAYMENT: 'Counter is locked because no shift is active.',
    },
    redactedFields: [],
    data: {
      activeShiftId: null,
      workstationName: null,
      openedByUserId: null,
      openedAtUtc: null,
      openingFloatCentavos: 0,
      pauseReason: null,
      pausedAtUtc: null,
      closeReason: null,
      countedCashCentavos: null,
      expectedCashCentavos: null,
      cashVarianceCentavos: null,
      retainedFloatCentavos: null,
      remittedCashCentavos: null,
      requiresVarianceAuthorization: false,
      lastClosedSummary: null,
      suggestedOpeningFloatCentavos: 50000,
      version: 1,
      ...dataOverrides,
    },
    ...overrides,
  };
}

test('UI-LC-01: CLOSED snapshot locks counter and guides directly to OPEN_SHIFT', () => {
  const snap = makeSnapshot();
  const vm = deriveCounterViewModel(snap);

  assert.equal(vm.isOperationalUnlocked, false);
  assert.equal(vm.lockBannerTitle, 'Register Closed');
  assert.equal(vm.primaryAction, 'OPEN_SHIFT');
  assert.equal(vm.showExpectedCash, false);
  assert.equal(canPerformAction(snap, 'OPEN_SHIFT'), true);
  assert.equal(canPerformAction(snap, 'FINALIZE_CLOSE'), false);
  assert.match(getBlockedOperationReason(snap, 'CREATE_ORDER') ?? '', /locked/i);
});

test('UI-LC-02 & UI-LC-03: Blind phase accepts omitted undefined fields and catches backend leaks even if blindPhase=false', () => {
  const blindOmitted = makeSnapshot(
    {
      currentState: 'CLOSING_BLIND_COUNT',
      stateLabel: 'Closing: Blind Cash Count',
      operationalSurface: 'PROGRESSIVE_STEP',
      blindPhase: true,
      allowedActions: ['SUBMIT_BLIND_COUNT'],
      redactedFields: ['expected_cash_centavos', 'cash_variance_centavos'],
    },
    {
      expectedCashCentavos: undefined,
      cashVarianceCentavos: undefined,
    },
  );

  const vm = deriveCounterViewModel(blindOmitted);
  assert.equal(vm.isOperationalUnlocked, false);
  assert.equal(resolveCloseWorkflowStep(blindOmitted), 'BLIND_COUNT');
  assert.equal(vm.showExpectedCash, false);
  assert.equal(assertBlindBarrierRespected(blindOmitted).ok, true);

  // Buggy server sets blindPhase=false during CLOSING_BLIND_COUNT and leaks expected cash
  const buggyBlind = makeSnapshot(
    {
      currentState: 'CLOSING_BLIND_COUNT',
      operationalSurface: 'PROGRESSIVE_STEP',
      blindPhase: false,
      allowedActions: ['SUBMIT_BLIND_COUNT'],
    },
    { expectedCashCentavos: 250000 },
  );
  const check = assertBlindBarrierRespected(buggyBlind);
  assert.equal(check.ok, false);
  assert.ok(check.violations.includes('BLIND_STATE_MISSING_BLIND_PHASE_FLAG'));
  assert.ok(check.violations.includes('EXPECTED_CASH_LEAKED_DURING_REDACTED_STATE'));

  // Buggy server leaks expected cash while ACTIVE
  const activeLeak = makeSnapshot(
    {
      currentState: 'ACTIVE',
      operationalSurface: 'UNLOCKED',
      blindPhase: false,
      allowedActions: ['PAUSE_SHIFT', 'INITIATE_CLOSE'],
    },
    { expectedCashCentavos: 120000 },
  );
  assert.equal(assertBlindBarrierRespected(activeLeak).ok, false);
});

test('UI-LC-04: Reconciliation reveals expected cash, branches cleanly, and unknown state fails closed', () => {
  const auditOnlySnap = makeSnapshot(
    {
      currentState: 'CLOSING_RECONCILIATION',
      operationalSurface: 'PROGRESSIVE_STEP',
      blindPhase: false,
      allowedActions: ['FINALIZE_CLOSE'],
    },
    {
      activeShiftId: 9,
      countedCashCentavos: 245000,
      expectedCashCentavos: 250000,
      cashVarianceCentavos: -5000,
      requiresVarianceAuthorization: false,
    },
  );
  const vm1 = deriveCounterViewModel(auditOnlySnap);
  assert.equal(vm1.closeWorkflowStep, 'RECONCILIATION');
  assert.equal(vm1.showExpectedCash, true);
  assert.equal(vm1.primaryAction, 'FINALIZE_CLOSE');

  const supervisorSnap = makeSnapshot(
    {
      currentState: 'CLOSING_RECONCILIATION',
      operationalSurface: 'PROGRESSIVE_STEP',
      blindPhase: false,
      allowedActions: ['REQUEST_VARIANCE_AUTHORIZATION'],
    },
    {
      activeShiftId: 9,
      countedCashCentavos: 185000,
      expectedCashCentavos: 200000,
      cashVarianceCentavos: -15000,
      requiresVarianceAuthorization: true,
    },
  );
  const vm2 = deriveCounterViewModel(supervisorSnap);
  assert.equal(vm2.primaryAction, 'REQUEST_VARIANCE_AUTHORIZATION');
  assert.match(vm2.lockBannerGuidance ?? '', /supervisor/i);

  // Unknown/corrupted state must fail closed with showExpectedCash = false
  const unknownSnap = makeSnapshot({
    currentState: 'UNRECOGNIZED_STATE' as PosShiftState,
    operationalSurface: 'LOCKED',
    allowedActions: [],
  });
  const vmUnknown = deriveCounterViewModel(unknownSnap);
  assert.equal(vmUnknown.isOperationalUnlocked, false);
  assert.equal(vmUnknown.showExpectedCash, false);
  assert.equal(vmUnknown.primaryAction, null);
  assert.equal(vmUnknown.lockBannerTitle, 'Register Locked');
});
