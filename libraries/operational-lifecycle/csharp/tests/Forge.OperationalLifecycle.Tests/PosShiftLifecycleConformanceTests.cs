using Forge.OperationalLifecycle;
using Xunit;

namespace Forge.OperationalLifecycle.Tests;

public sealed class PosShiftLifecycleConformanceTests
{
    private static readonly ShiftActor Cashier = new(2, ["CASHIER"]);
    private static readonly ShiftActor StockClerk = new(3, ["INVENTORY"]);
    private static readonly ShiftActor Owner = new(1, ["OWNER"]);

    [Fact]
    public void LC01_CounterOperations_AreStrictlyBlocked_WhenClosed()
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
    }

    [Fact]
    public void LC02_OpenShift_ValidatesRequiredInputsAndRoles_BeforeUnlocking()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy { RequireEquipmentMeters = true });
        var closed = PosShiftRecord.InitialClosed();

        // Unauthorized role denied 403
        var forbidden = engine.OpenShift(closed, StockClerk, new OpenShiftRequest(1, "Front Counter", 500_00));
        Assert.False(forbidden.IsSuccess);
        Assert.Equal(403, forbidden.HttpStatusCode);
        Assert.Equal(PosShiftState.Closed, forbidden.Record.State);

        // Missing workstation rejected 400
        var noStation = engine.OpenShift(closed, Cashier, new OpenShiftRequest(1, "   ", 500_00));
        Assert.False(noStation.IsSuccess);
        Assert.Equal(400, noStation.HttpStatusCode);

        // Missing required meters rejected 400
        var noMeters = engine.OpenShift(closed, Cashier, new OpenShiftRequest(1, "Front Counter", 500_00));
        Assert.False(noMeters.IsSuccess);
        Assert.Equal(400, noMeters.HttpStatusCode);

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
    public void LC04_PauseLocksCounter_AndResumeUnlocks()
    {
        var engine = new PosShiftLifecycleEngine();
        var active = engine.OpenShift(PosShiftRecord.InitialClosed(), Cashier, new OpenShiftRequest(10, "Counter 1", 1000_00)).Record;

        var paused = engine.PauseShift(active, Cashier, new PauseShiftRequest("LUNCH_BREAK"));
        Assert.True(paused.IsSuccess);
        Assert.Equal(PosShiftState.Paused, paused.Record.State);
        Assert.Equal(OperationalSurface.Locked, paused.Snapshot.OperationalSurface);
        Assert.Equal(409, engine.GuardOperation(paused.Record, PosOperationalCommand.RecordPayment).HttpStatusCode);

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

        // LC07: SubmitBlindCount commits blind count and NOW reveals expected cash & exact variance
        var recon = engine.SubmitBlindCount(
            blind.Record,
            Cashier,
            new SubmitBlindCountRequest(
                CountedCashCentavos: 2450_00,
                RetainedFloatCentavos: 500_00,
                ComputedExpectedCashCentavos: 2500_00));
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
    public void LC08_LC09_SupervisorApprovalPolicy_BlocksDirectCloseOnVariance_AndEnforcesSupervisorRole()
    {
        var engine = new PosShiftLifecycleEngine(new DefaultPosShiftPolicy
        {
            VarianceApprovalMode = VarianceApprovalMode.SupervisorApprovalRequired,
            VarianceToleranceCentavos = 10_00
        });

        var active = engine.OpenShift(PosShiftRecord.InitialClosed(), Cashier, new OpenShiftRequest(12, "Counter 2", 500_00)).Record;
        var blind = engine.InitiateClose(active, Cashier, new InitiateCloseRequest("SHIFT_HANDOVER")).Record;
        var recon = engine.SubmitBlindCount(
            blind,
            Cashier,
            new SubmitBlindCountRequest(
                CountedCashCentavos: 1850_00,
                RetainedFloatCentavos: 500_00,
                ComputedExpectedCashCentavos: 2000_00));

        Assert.True(recon.Snapshot.Data.RequiresVarianceAuthorization);
        Assert.Equal([PosShiftAction.RequestVarianceAuthorization], recon.Snapshot.AllowedActions);

        // Direct finalize blocked by supervisor policy
        var directBlocked = engine.FinalizeClose(recon.Record, Cashier);
        Assert.False(directBlocked.IsSuccess);
        Assert.Equal(409, directBlocked.HttpStatusCode);
        Assert.Equal("SUPERVISOR_AUTHORIZATION_REQUIRED", directBlocked.ErrorCode);

        // Move to ClosingAuthorization
        var authPending = engine.RequestVarianceAuthorization(
            recon.Record,
            Cashier,
            new RequestVarianceAuthorizationRequest("Short PHP 150.00 during rush hour"));
        Assert.True(authPending.IsSuccess);
        Assert.Equal(PosShiftState.ClosingAuthorization, authPending.Record.State);
        Assert.Empty(engine.BuildSnapshot(authPending.Record, Cashier).AllowedActions);
        Assert.Equal([PosShiftAction.AuthorizeAndFinalizeClose], engine.BuildSnapshot(authPending.Record, Owner).AllowedActions);

        // LC09: Cashier cannot self-authorize variance (403)
        var selfApprove = engine.AuthorizeAndFinalizeClose(
            authPending.Record,
            Cashier,
            new AuthorizeAndFinalizeRequest("Self approved"));
        Assert.False(selfApprove.IsSuccess);
        Assert.Equal(403, selfApprove.HttpStatusCode);

        // Owner authorizes and finalizes -> re-locks back to Closed
        var approved = engine.AuthorizeAndFinalizeClose(
            authPending.Record,
            Owner,
            new AuthorizeAndFinalizeRequest("Verified drawer and logged payroll deduction"));
        Assert.True(approved.IsSuccess);
        Assert.Equal("SHIFT_VARIANCE_AUTHORIZED_AND_CLOSED", approved.AuditEvent);
        Assert.Equal(PosShiftState.Closed, approved.Record.State);
        Assert.Equal(Owner.UserId, approved.Record.LastClosedSummary!.VarianceApprovedByUserId);
        Assert.Equal(409, engine.GuardOperation(approved.Record, PosOperationalCommand.CreateOrder).HttpStatusCode);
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
            new SubmitBlindCountRequest(500_00, 500_00, 500_00, DeferEquipmentMeters: true));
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
            new SubmitBlindCountRequest(500_00, 500_00, 500_00, DeferEquipmentMeters: true));
        Assert.True(allowedDefer.IsSuccess);
        Assert.True(allowedDefer.Record.MetersDeferred);
    }
}
