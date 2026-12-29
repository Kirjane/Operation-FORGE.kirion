using System.Text.Json;
using Forge.OperationalLifecycle;
using Xunit;

namespace Forge.OperationalLifecycle.Tests;

public sealed class PosShiftLifecycleConformanceTests
{
    private static readonly ShiftActor Cashier = new(2, ["CASHIER"]);
    private static readonly ShiftActor StockClerk = new(3, ["INVENTORY"]);
    private static readonly ShiftActor Owner = new(1, ["OWNER"]);

    [Fact]
    public void LC01_CounterOperations_AreStrictlyBlocked_WhenClosed_WithCanonicalWireJson()
    {
        var engine = new PosShiftLifecycleEngine();
        var closed = PosShiftRecord.InitialClosed();

        foreach (var cmd in Enum.GetValues<PosOperationalCommand>())
        {
            var decision = engine.GuardOperation(closed, cmd);
            Assert.False(decision.IsAllowed);
            Assert.Equal(409, decision.HttpStatusCode);
            Assert.Equal("OPERATIONAL_SURFACE_LOCKED", decision.ErrorCode);
        }

        var snapshot = engine.BuildSnapshot(closed, Cashier);
        Assert.Equal(OperationalSurface.Locked, snapshot.OperationalSurface);
        Assert.Equal([PosShiftAction.OpenShift], snapshot.AllowedActions);
        Assert.Equal(4, snapshot.BlockedOperations.Count);
        Assert.True(snapshot.BlockedOperations.ContainsKey("CREATE_ORDER"));
        Assert.True(snapshot.BlockedOperations.ContainsKey("RECORD_PAYMENT"));

        // Verify exact UPPER_SNAKE_CASE wire compatibility with TypeScript & pos-shift-lifecycle.json
        var json = JsonSerializer.Serialize(snapshot, LifecycleJsonOptions.Default);
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("CLOSED", doc.RootElement.GetProperty("currentState").GetString());
        Assert.Equal("LOCKED", doc.RootElement.GetProperty("operationalSurface").GetString());
        Assert.Equal("OPEN_SHIFT", doc.RootElement.GetProperty("allowedActions")[0].GetString());
        Assert.True(doc.RootElement.GetProperty("blockedOperations").TryGetProperty("CREATE_ORDER", out _));
    }

    [Fact]
    public void LC02_OpenShift_ValidatesRequiredInputsMetersAndActor_BeforeUnlocking()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy { RequireEquipmentMeters = true });
        var closed = PosShiftRecord.InitialClosed();

        // Invalid actor UserId rejected 400
        var invalidActor = engine.OpenShift(closed, new ShiftActor(0, ["CASHIER"]), new OpenShiftRequest(1, "Front Counter", 500_00));
        Assert.False(invalidActor.IsSuccess);
        Assert.Equal(400, invalidActor.HttpStatusCode);

        // Unauthorized role denied 403
        var forbidden = engine.OpenShift(closed, StockClerk, new OpenShiftRequest(1, "Front Counter", 500_00));
        Assert.False(forbidden.IsSuccess);
        Assert.Equal(403, forbidden.HttpStatusCode);
        Assert.Equal(PosShiftState.Closed, forbidden.Record.State);

        // Negative equipment meter rejected 400
        var negMeter = engine.OpenShift(
            closed,
            Cashier,
            new OpenShiftRequest(1, "Front Counter", 500_00, new Dictionary<string, long> { ["Copier1"] = -5 }));
        Assert.False(negMeter.IsSuccess);
        Assert.Equal(400, negMeter.HttpStatusCode);

        // Valid open unlocks counter
        var opened = engine.OpenShift(
            closed,
            Cashier,
            new OpenShiftRequest(1, "Front Counter", 500_00, new Dictionary<string, long> { ["Copier1"] = 10200 }));
        Assert.True(opened.IsSuccess);
        Assert.Equal("SHIFT_OPENED", opened.AuditEvent);
        Assert.Equal(PosShiftState.Active, opened.Record.State);
        Assert.Equal(OperationalSurface.Unlocked, opened.Snapshot.OperationalSurface);
        Assert.True(engine.GuardOperation(opened.Record, PosOperationalCommand.CreateOrder).IsAllowed);
    }

    [Fact]
    public void LC04_PauseLocksCounter_SupportsResume_AndAllowsEmergencyInitiateCloseDirectly()
    {
        var engine = new PosShiftLifecycleEngine();
        var active = engine.OpenShift(PosShiftRecord.InitialClosed(), Cashier, new OpenShiftRequest(10, "Counter 1", 1000_00)).Record;

        var paused = engine.PauseShift(active, Cashier, new PauseShiftRequest("LUNCH_BREAK"));
        Assert.True(paused.IsSuccess);
        Assert.Equal(PosShiftState.Paused, paused.Record.State);
        Assert.Equal(OperationalSurface.Locked, paused.Snapshot.OperationalSurface);
        Assert.Contains(PosShiftAction.ResumeShift, paused.Snapshot.AllowedActions);
        Assert.Contains(PosShiftAction.InitiateClose, paused.Snapshot.AllowedActions);
        Assert.Equal(409, engine.GuardOperation(paused.Record, PosOperationalCommand.RecordPayment).HttpStatusCode);

        // Emergency close directly from PAUSED without briefly unlocking counter
        var closeFromPaused = engine.InitiateClose(paused.Record, Cashier, new InitiateCloseRequest("EMERGENCY_OUTAGE", IsEmergencyOutage: true));
        Assert.True(closeFromPaused.IsSuccess);
        Assert.Equal(PosShiftState.ClosingBlindCount, closeFromPaused.Record.State);

        var resumed = engine.ResumeShift(paused.Record, Cashier);
        Assert.True(resumed.IsSuccess);
        Assert.Equal(PosShiftState.Active, resumed.Record.State);
        Assert.True(engine.GuardOperation(resumed.Record, PosOperationalCommand.RecordPayment).IsAllowed);
    }

    [Fact]
    public void LC05_LC06_LC07_LC10_ProgressiveBlindClose_WithholdsExpectedCash_ThenReveals_ThenRelocks()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy
        {
            VarianceApprovalMode = VarianceApprovalMode.AuditAndFlag,
            VarianceToleranceCentavos = 0
        });

        var active = engine.OpenShift(PosShiftRecord.InitialClosed(), Cashier, new OpenShiftRequest(11, "Front Counter", 500_00)).Record;

        // LC06: Skipping straight to FinalizeClose from Active fails 409
        var skipFromActive = engine.FinalizeClose(active, Cashier);
        Assert.False(skipFromActive.IsSuccess);
        Assert.Equal(409, skipFromActive.HttpStatusCode);

        // LC05: InitiateClose locks counter and enters Blind phase with expected cash REDACTED
        var blind = engine.InitiateClose(active, Cashier, new InitiateCloseRequest("EOD_CLOSE"));
        Assert.True(blind.IsSuccess);
        Assert.Equal(PosShiftState.ClosingBlindCount, blind.Record.State);
        Assert.True(blind.Snapshot.BlindPhase);
        Assert.Equal(OperationalSurface.ProgressiveStep, blind.Snapshot.OperationalSurface);
        Assert.Null(blind.Snapshot.Data.ExpectedCashCentavos);
        Assert.Null(blind.Snapshot.Data.CashVarianceCentavos);
        Assert.Contains("expected_cash_centavos", blind.Snapshot.RedactedFields);
        Assert.Equal(409, engine.GuardOperation(blind.Record, PosOperationalCommand.CreateOrder).HttpStatusCode);

        // LC06: Skipping straight to FinalizeClose from BlindCount fails 409
        var skipFromBlind = engine.FinalizeClose(blind.Record, Cashier);
        Assert.False(skipFromBlind.IsSuccess);
        Assert.Equal(409, skipFromBlind.HttpStatusCode);

        // LC07: SubmitBlindCount takes server-computed expected cash outside client request DTO
        var recon = engine.SubmitBlindCount(
            blind.Record,
            Cashier,
            new SubmitBlindCountRequest(CountedCashCentavos: 2450_00, RetainedFloatCentavos: 500_00),
            serverComputedExpectedCashCentavos: 2500_00);
        Assert.True(recon.IsSuccess);
        Assert.Equal(PosShiftState.ClosingReconciliation, recon.Record.State);
        Assert.False(recon.Snapshot.BlindPhase);
        Assert.Equal(2450_00, recon.Snapshot.Data.CountedCashCentavos);
        Assert.Equal(2500_00, recon.Snapshot.Data.ExpectedCashCentavos);
        Assert.Equal(-50_00, recon.Snapshot.Data.CashVarianceCentavos);
        Assert.Equal(1950_00, recon.Snapshot.Data.RemittedCashCentavos);
        Assert.False(recon.Snapshot.Data.RequiresVarianceAuthorization);
        Assert.Equal(409, engine.GuardOperation(recon.Record, PosOperationalCommand.CreateOrder).HttpStatusCode);

        // LC10: FinalizeClose emits immutable summary and immediately re-locks counter back to Closed
        var closed = engine.FinalizeClose(recon.Record, Cashier);
        Assert.True(closed.IsSuccess);
        Assert.Equal("SHIFT_CLOSED", closed.AuditEvent);
        Assert.Equal(PosShiftState.Closed, closed.Record.State);
        Assert.Equal(OperationalSurface.Locked, closed.Snapshot.OperationalSurface);
        Assert.NotNull(closed.Record.LastClosedSummary);
        Assert.Equal(-50_00, closed.Record.LastClosedSummary!.CashVarianceCentavos);
        Assert.True(closed.Record.LastClosedSummary.VarianceFlagged);
        Assert.Equal(500_00, closed.Snapshot.Data.SuggestedOpeningFloatCentavos);
        Assert.Equal(409, engine.GuardOperation(closed.Record, PosOperationalCommand.CreateOrder).HttpStatusCode);
    }

    [Fact]
    public void LC08_LC09_SupervisorDualCustodyPolicy_BlocksDirectCloseAndSelfApproval()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy
        {
            VarianceApprovalMode = VarianceApprovalMode.SupervisorApprovalRequired,
            VarianceToleranceCentavos = 10_00,
            AllowSupervisorSelfApproval = false
        });

        var active = engine.OpenShift(PosShiftRecord.InitialClosed(), Owner, new OpenShiftRequest(12, "Counter 2", 500_00)).Record;
        var blind = engine.InitiateClose(active, Owner, new InitiateCloseRequest("SHIFT_HANDOVER")).Record;
        var recon = engine.SubmitBlindCount(
            blind,
            Owner,
            new SubmitBlindCountRequest(CountedCashCentavos: 1850_00, RetainedFloatCentavos: 500_00),
            serverComputedExpectedCashCentavos: 2000_00);

        Assert.True(recon.Snapshot.Data.RequiresVarianceAuthorization);
        Assert.Equal([PosShiftAction.RequestVarianceAuthorization], recon.Snapshot.AllowedActions);

        var directBlocked = engine.FinalizeClose(recon.Record, Owner);
        Assert.False(directBlocked.IsSuccess);
        Assert.Equal(409, directBlocked.HttpStatusCode);
        Assert.Equal("SUPERVISOR_AUTHORIZATION_REQUIRED", directBlocked.ErrorCode);

        var authPending = engine.RequestVarianceAuthorization(
            recon.Record,
            Owner,
            new RequestVarianceAuthorizationRequest("Short PHP 150.00 during rush hour"));
        Assert.True(authPending.IsSuccess);

        // LC09: Cashier cannot approve (403)
        var cashierApprove = engine.AuthorizeAndFinalizeClose(authPending.Record, Cashier, new AuthorizeAndFinalizeRequest("Cashier tried"));
        Assert.False(cashierApprove.IsSuccess);
        Assert.Equal(403, cashierApprove.HttpStatusCode);

        // Dual-custody policy blocks opener from self-approving (403)
        var selfApprove = engine.AuthorizeAndFinalizeClose(authPending.Record, Owner, new AuthorizeAndFinalizeRequest("Self approved"));
        Assert.False(selfApprove.IsSuccess);
        Assert.Equal(403, selfApprove.HttpStatusCode);
        Assert.Equal("SUPERVISOR_POLICY_REJECTED", selfApprove.ErrorCode);

        // Independent supervisor approves -> re-locks back to Closed
        var manager = new ShiftActor(9, ["SUPERVISOR"]);
        var approved = engine.AuthorizeAndFinalizeClose(
            authPending.Record,
            manager,
            new AuthorizeAndFinalizeRequest("Verified drawer and logged variance"));
        Assert.True(approved.IsSuccess);
        Assert.Equal("SHIFT_VARIANCE_AUTHORIZED_AND_CLOSED", approved.AuditEvent);
        Assert.Equal(PosShiftState.Closed, approved.Record.State);
        Assert.Equal(manager.UserId, approved.Record.LastClosedSummary!.VarianceApprovedByUserId);
    }

    [Fact]
    public void LC11_CompareAndSetVersion_OverflowSafety_AndCorruptedStateFailClosed()
    {
        var engine = new PosShiftLifecycleEngine();
        var opened = engine.OpenShift(PosShiftRecord.InitialClosed(), Cashier, new OpenShiftRequest(15, "Counter 1", 500_00, ExpectedVersion: 0));
        Assert.True(opened.IsSuccess);

        // Stale version rejected with 409 CONCURRENCY_VERSION_MISMATCH
        var stalePause = engine.PauseShift(opened.Record, Cashier, new PauseShiftRequest("LUNCH", ExpectedVersion: 0));
        Assert.False(stalePause.IsSuccess);
        Assert.Equal(409, stalePause.HttpStatusCode);
        Assert.Equal("CONCURRENCY_VERSION_MISMATCH", stalePause.ErrorCode);

        // Arithmetic overflow returns structured 400 instead of throwing OverflowException
        var blind = engine.InitiateClose(opened.Record, Cashier, new InitiateCloseRequest("EOD_CLOSE")).Record;
        var overflowRes = engine.SubmitBlindCount(
            blind,
            Cashier,
            new SubmitBlindCountRequest(CountedCashCentavos: long.MaxValue, RetainedFloatCentavos: 0),
            serverComputedExpectedCashCentavos: -10);
        Assert.False(overflowRes.IsSuccess);
        Assert.Equal(400, overflowRes.HttpStatusCode);
        Assert.Equal("ARITHMETIC_OVERFLOW", overflowRes.ErrorCode);

        // Corrupted ClosingReconciliation missing blind count fields fails closed (no silent $0 fabrication)
        var corrupted = blind with { State = PosShiftState.ClosingReconciliation, CountedCashCentavos = null };
        var finalizeCorrupted = engine.FinalizeClose(corrupted, Cashier);
        Assert.False(finalizeCorrupted.IsSuccess);
        Assert.Equal(409, finalizeCorrupted.HttpStatusCode);
        Assert.Equal("CORRUPTED_RECONCILIATION_STATE", finalizeCorrupted.ErrorCode);

        // Unknown/corrupted enum value fails closed with redacted expected cash
        var invalidEnum = opened.Record with { State = (PosShiftState)999, ExpectedCashCentavos = 999_00 };
        var invalidSnap = engine.BuildSnapshot(invalidEnum, Cashier);
        Assert.Equal(OperationalSurface.Locked, invalidSnap.OperationalSurface);
        Assert.Null(invalidSnap.Data.ExpectedCashCentavos);
        Assert.Empty(invalidSnap.AllowedActions);
    }

    [Fact]
    public void EmergencyMeterDeferral_AllowedOnlyOnEmergencyOutage()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy
        {
            RequireEquipmentMeters = true,
            AllowEmergencyMeterDeferral = true
        });

        var active = engine.OpenShift(
            PosShiftRecord.InitialClosed(),
            Cashier,
            new OpenShiftRequest(13, "Front Counter", 500_00, new Dictionary<string, long> { ["Copier1"] = 5000 })).Record;

        var normalBlind = engine.InitiateClose(active, Cashier, new InitiateCloseRequest("EOD_CLOSE", IsEmergencyOutage: false)).Record;
        var deniedDefer = engine.SubmitBlindCount(
            normalBlind,
            Cashier,
            new SubmitBlindCountRequest(500_00, 500_00, DeferEquipmentMeters: true),
            serverComputedExpectedCashCentavos: 500_00);
        Assert.False(deniedDefer.IsSuccess);
        Assert.Equal(400, deniedDefer.HttpStatusCode);

        var active2 = engine.OpenShift(
            PosShiftRecord.InitialClosed(),
            Cashier,
            new OpenShiftRequest(14, "Front Counter", 500_00, new Dictionary<string, long> { ["Copier1"] = 5000 })).Record;
        var outageBlind = engine.InitiateClose(active2, Cashier, new InitiateCloseRequest("EMERGENCY_OUTAGE", IsEmergencyOutage: true)).Record;
        var allowedDefer = engine.SubmitBlindCount(
            outageBlind,
            Cashier,
            new SubmitBlindCountRequest(500_00, 500_00, DeferEquipmentMeters: true),
            serverComputedExpectedCashCentavos: 500_00);
        Assert.True(allowedDefer.IsSuccess);
        Assert.True(allowedDefer.Record.MetersDeferred);
    }
}
