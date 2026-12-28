namespace Forge.OperationalLifecycle;

public enum PosShiftState
{
    Closed,
    Active,
    Paused,
    ClosingBlindCount,
    ClosingReconciliation,
    ClosingAuthorization
}

public enum PosShiftAction
{
    OpenShift,
    PauseShift,
    ResumeShift,
    InitiateClose,
    SubmitBlindCount,
    RequestVarianceAuthorization,
    FinalizeClose,
    AuthorizeAndFinalizeClose
}

public enum PosOperationalCommand
{
    CreateOrder,
    RecordPayment,
    RecordDrawerPayout,
    LogOperationalSpoilage
}

public enum VarianceApprovalMode
{
    AuditAndFlag,
    SupervisorApprovalRequired
}

public sealed record ShiftActor(
    long UserId,
    IReadOnlyCollection<string> Roles)
{
    public bool HasAnyRole(IEnumerable<string> requiredRoles) =>
        Roles.Any(r => requiredRoles.Contains(r, StringComparer.OrdinalIgnoreCase));
}

public sealed record OpenShiftRequest(
    long ShiftId,
    string WorkstationName,
    long OpeningFloatCentavos,
    IReadOnlyDictionary<string, long>? OpeningEquipmentMeters = null,
    DateTimeOffset? TimestampUtc = null);

public sealed record PauseShiftRequest(
    string PauseReason,
    DateTimeOffset? TimestampUtc = null);

public sealed record InitiateCloseRequest(
    string CloseReason,
    bool IsEmergencyOutage = false,
    DateTimeOffset? TimestampUtc = null);

public sealed record SubmitBlindCountRequest(
    long CountedCashCentavos,
    long RetainedFloatCentavos,
    long ComputedExpectedCashCentavos,
    bool DeferEquipmentMeters = false,
    IReadOnlyDictionary<string, long>? ClosingEquipmentMeters = null,
    DateTimeOffset? TimestampUtc = null);

public sealed record RequestVarianceAuthorizationRequest(
    string VarianceNote,
    DateTimeOffset? TimestampUtc = null);

public sealed record FinalizeCloseRequest(
    string? Note = null,
    DateTimeOffset? TimestampUtc = null);

public sealed record AuthorizeAndFinalizeRequest(
    string ApprovalNote,
    DateTimeOffset? TimestampUtc = null);

public sealed record PosShiftSummary(
    long ShiftId,
    string WorkstationName,
    long OpenedByUserId,
    long ClosedByUserId,
    long? VarianceApprovedByUserId,
    string CloseReason,
    long OpeningFloatCentavos,
    long CountedCashCentavos,
    long ExpectedCashCentavos,
    long CashVarianceCentavos,
    long RemittedCashCentavos,
    long RetainedFloatCentavos,
    bool VarianceFlagged,
    bool MetersDeferred,
    DateTimeOffset OpenedAtUtc,
    DateTimeOffset ClosedAtUtc);

public sealed record PosShiftRecord(
    PosShiftState State,
    long? ActiveShiftId,
    string? WorkstationName,
    long? OpenedByUserId,
    DateTimeOffset? OpenedAtUtc,
    long OpeningFloatCentavos,
    string? PauseReason,
    DateTimeOffset? PausedAtUtc,
    string? CloseReason,
    bool IsEmergencyOutage,
    long? CountedCashCentavos,
    long? ExpectedCashCentavos,
    long? CashVarianceCentavos,
    long? RetainedFloatCentavos,
    long? RemittedCashCentavos,
    bool MetersDeferred,
    string? VarianceNote,
    long? VarianceApprovedByUserId,
    PosShiftSummary? LastClosedSummary,
    long Version)
{
    public static PosShiftRecord InitialClosed() =>
        new(
            State: PosShiftState.Closed,
            ActiveShiftId: null,
            WorkstationName: null,
            OpenedByUserId: null,
            OpenedAtUtc: null,
            OpeningFloatCentavos: 0,
            PauseReason: null,
            PausedAtUtc: null,
            CloseReason: null,
            IsEmergencyOutage: false,
            CountedCashCentavos: null,
            ExpectedCashCentavos: null,
            CashVarianceCentavos: null,
            RetainedFloatCentavos: null,
            RemittedCashCentavos: null,
            MetersDeferred: false,
            VarianceNote: null,
            VarianceApprovedByUserId: null,
            LastClosedSummary: null,
            Version: 0);
}

/// <summary>
/// Safe server-to-client projection. ExpectedCashCentavos and CashVarianceCentavos
/// are physically null during Active, Paused, and ClosingBlindCount states.
/// </summary>
public sealed record PosShiftProjection(
    long? ActiveShiftId,
    string? WorkstationName,
    long? OpenedByUserId,
    DateTimeOffset? OpenedAtUtc,
    long OpeningFloatCentavos,
    string? PauseReason,
    DateTimeOffset? PausedAtUtc,
    string? CloseReason,
    long? CountedCashCentavos,
    long? ExpectedCashCentavos,
    long? CashVarianceCentavos,
    long? RetainedFloatCentavos,
    long? RemittedCashCentavos,
    bool RequiresVarianceAuthorization,
    PosShiftSummary? LastClosedSummary,
    long SuggestedOpeningFloatCentavos,
    long Version);

public interface IPosShiftPolicy
{
    VarianceApprovalMode VarianceApprovalMode { get; }
    long VarianceToleranceCentavos { get; }
    IReadOnlyCollection<string> OperatorRoles { get; }
    IReadOnlyCollection<string> SupervisorRoles { get; }

    string? ValidateOpenShift(OpenShiftRequest request);
    string? ValidatePauseShift(PauseShiftRequest request);
    string? ValidateBlindCount(PosShiftRecord current, SubmitBlindCountRequest request);
}

public sealed class DefaultPosShiftPolicy : IPosShiftPolicy
{
    public VarianceApprovalMode VarianceApprovalMode { get; init; } = VarianceApprovalMode.AuditAndFlag;
    public long VarianceToleranceCentavos { get; init; } = 0;
    public bool RequireEquipmentMeters { get; init; } = false;
    public bool AllowEmergencyMeterDeferral { get; init; } = true;

    public IReadOnlyCollection<string> OperatorRoles { get; init; } =
        ["OWNER", "CASHIER", "COUNTER_STAFF", "PRINT_STAFF"];

    public IReadOnlyCollection<string> SupervisorRoles { get; init; } =
        ["OWNER", "SUPERVISOR", "MANAGER"];

    public string? ValidateOpenShift(OpenShiftRequest request)
    {
        if (request.ShiftId <= 0)
            return "A valid ShiftId is required to open a shift.";
        if (string.IsNullOrWhiteSpace(request.WorkstationName))
            return "WorkstationName is required before unlocking the counter.";
        if (request.OpeningFloatCentavos < 0)
            return "Opening float cannot be negative.";
        if (RequireEquipmentMeters && (request.OpeningEquipmentMeters is null || request.OpeningEquipmentMeters.Count == 0))
            return "Opening equipment meter readings are required by shop policy.";
        return null;
    }

    public string? ValidatePauseShift(PauseShiftRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.PauseReason))
            return "PauseReason is required to pause an active shift.";
        return null;
    }

    public string? ValidateBlindCount(PosShiftRecord current, SubmitBlindCountRequest request)
    {
        if (request.CountedCashCentavos < 0)
            return "Counted cash cannot be negative.";
        if (request.RetainedFloatCentavos < 0)
            return "Retained drawer float cannot be negative.";
        if (request.RetainedFloatCentavos > request.CountedCashCentavos)
            return "Retained drawer float cannot exceed total counted cash.";
        if (request.DeferEquipmentMeters && (!AllowEmergencyMeterDeferral || !current.IsEmergencyOutage))
            return "Equipment meters may only be deferred during an emergency outage close.";
        if (RequireEquipmentMeters && !request.DeferEquipmentMeters &&
            (request.ClosingEquipmentMeters is null || request.ClosingEquipmentMeters.Count == 0))
            return "Closing equipment meter readings are required unless deferred during an emergency outage.";
        return null;
    }
}

public sealed class PosShiftLifecycleEngine
{
    public const string LifecycleId = "pos_shift_cash_lifecycle";
    private readonly IPosShiftPolicy _policy;

    public PosShiftLifecycleEngine(IPosShiftPolicy? policy = null)
    {
        _policy = policy ?? new DefaultPosShiftPolicy();
    }

    public LifecycleGuardDecision GuardOperation(PosShiftRecord record, PosOperationalCommand command)
    {
        if (record.State == PosShiftState.Active)
            return LifecycleGuardDecision.Allow();

        var reason = record.State switch
        {
            PosShiftState.Closed => "Counter is locked because no shift is active. Start a shift first.",
            PosShiftState.Paused => "Counter is locked while the current shift is paused. Resume the shift first.",
            PosShiftState.ClosingBlindCount => "Counter is locked while shift blind cash count is in progress.",
            PosShiftState.ClosingReconciliation => "Counter is locked while shift reconciliation is in progress.",
            PosShiftState.ClosingAuthorization => "Counter is locked pending supervisor variance authorization.",
            _ => "Counter is locked in the current lifecycle state."
        };

        return LifecycleGuardDecision.Deny(409, "OPERATIONAL_SURFACE_LOCKED", $"{command}: {reason}");
    }

    public bool RequiresSupervisorVarianceAuthorization(PosShiftRecord record)
    {
        if (_policy.VarianceApprovalMode != VarianceApprovalMode.SupervisorApprovalRequired)
            return false;
        if (!record.CashVarianceCentavos.HasValue)
            return false;
        var absVariance = record.CashVarianceCentavos.Value == long.MinValue
            ? long.MaxValue
            : Math.Abs(record.CashVarianceCentavos.Value);
        return absVariance > _policy.VarianceToleranceCentavos;
    }

    public LifecycleSnapshot<PosShiftState, PosShiftAction, PosShiftProjection> BuildSnapshot(
        PosShiftRecord record,
        ShiftActor actor)
    {
        var surface = record.State switch
        {
            PosShiftState.Active => OperationalSurface.Unlocked,
            PosShiftState.ClosingBlindCount or PosShiftState.ClosingReconciliation or PosShiftState.ClosingAuthorization
                => OperationalSurface.ProgressiveStep,
            _ => OperationalSurface.Locked
        };

        var label = record.State switch
        {
            PosShiftState.Closed => "Register Closed",
            PosShiftState.Active => "Shift Active",
            PosShiftState.Paused => "Shift Paused",
            PosShiftState.ClosingBlindCount => "Closing: Blind Cash Count",
            PosShiftState.ClosingReconciliation => "Closing: Reconciliation & Review",
            PosShiftState.ClosingAuthorization => "Closing: Variance Authorization",
            _ => record.State.ToString()
        };

        var blindPhase = record.State == PosShiftState.ClosingBlindCount;
        var redactFinancials = record.State is PosShiftState.Active or PosShiftState.Paused or PosShiftState.ClosingBlindCount;

        var redactedFields = record.State switch
        {
            PosShiftState.ClosingBlindCount => new[] { "expected_cash_centavos", "cash_variance_centavos", "total_cash_sales_centavos" },
            PosShiftState.Active or PosShiftState.Paused => new[] { "expected_cash_centavos", "cash_variance_centavos" },
            _ => Array.Empty<string>()
        };

        var allowed = new List<PosShiftAction>();
        var isOperator = actor.HasAnyRole(_policy.OperatorRoles);
        var isSupervisor = actor.HasAnyRole(_policy.SupervisorRoles);
        var needsSupervisor = RequiresSupervisorVarianceAuthorization(record);

        switch (record.State)
        {
            case PosShiftState.Closed:
                if (isOperator) allowed.Add(PosShiftAction.OpenShift);
                break;
            case PosShiftState.Active:
                if (isOperator)
                {
                    allowed.Add(PosShiftAction.PauseShift);
                    allowed.Add(PosShiftAction.InitiateClose);
                }
                break;
            case PosShiftState.Paused:
                if (isOperator) allowed.Add(PosShiftAction.ResumeShift);
                break;
            case PosShiftState.ClosingBlindCount:
                if (isOperator) allowed.Add(PosShiftAction.SubmitBlindCount);
                break;
            case PosShiftState.ClosingReconciliation:
                if (isOperator)
                {
                    allowed.Add(needsSupervisor
                        ? PosShiftAction.RequestVarianceAuthorization
                        : PosShiftAction.FinalizeClose);
                }
                break;
            case PosShiftState.ClosingAuthorization:
                if (isSupervisor) allowed.Add(PosShiftAction.AuthorizeAndFinalizeClose);
                break;
        }

        var blockedOps = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var cmd in Enum.GetValues<PosOperationalCommand>())
        {
            var g = GuardOperation(record, cmd);
            if (!g.IsAllowed && g.BlockedReason is not null)
                blockedOps[cmd.ToString()] = g.BlockedReason;
        }

        var projection = new PosShiftProjection(
            ActiveShiftId: record.ActiveShiftId,
            WorkstationName: record.WorkstationName,
            OpenedByUserId: record.OpenedByUserId,
            OpenedAtUtc: record.OpenedAtUtc,
            OpeningFloatCentavos: record.OpeningFloatCentavos,
            PauseReason: record.PauseReason,
            PausedAtUtc: record.PausedAtUtc,
            CloseReason: record.CloseReason,
            CountedCashCentavos: record.CountedCashCentavos,
            ExpectedCashCentavos: redactFinancials ? null : record.ExpectedCashCentavos,
            CashVarianceCentavos: redactFinancials ? null : record.CashVarianceCentavos,
            RetainedFloatCentavos: record.RetainedFloatCentavos,
            RemittedCashCentavos: record.RemittedCashCentavos,
            RequiresVarianceAuthorization: !redactFinancials && needsSupervisor,
            LastClosedSummary: record.LastClosedSummary,
            SuggestedOpeningFloatCentavos: record.LastClosedSummary?.RetainedFloatCentavos ?? 0,
            Version: record.Version);

        return new LifecycleSnapshot<PosShiftState, PosShiftAction, PosShiftProjection>(
            LifecycleId,
            record.State,
            label,
            surface,
            blindPhase,
            allowed,
            blockedOps,
            redactedFields,
            projection);
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> OpenShift(
        PosShiftRecord current,
        ShiftActor actor,
        OpenShiftRequest request)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to open a shift.");
        if (current.State != PosShiftState.Closed)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot open shift from state {current.State}.");

        var err = _policy.ValidateOpenShift(request);
        if (err is not null)
            return Fail(current, actor, 400, "OPEN_SHIFT_VALIDATION_FAILED", err);

        var now = request.TimestampUtc ?? DateTimeOffset.UtcNow;
        var next = current with
        {
            State = PosShiftState.Active,
            ActiveShiftId = request.ShiftId,
            WorkstationName = request.WorkstationName.Trim(),
            OpenedByUserId = actor.UserId,
            OpenedAtUtc = now,
            OpeningFloatCentavos = request.OpeningFloatCentavos,
            PauseReason = null,
            PausedAtUtc = null,
            CloseReason = null,
            IsEmergencyOutage = false,
            CountedCashCentavos = null,
            ExpectedCashCentavos = null,
            CashVarianceCentavos = null,
            RetainedFloatCentavos = null,
            RemittedCashCentavos = null,
            MetersDeferred = false,
            VarianceNote = null,
            VarianceApprovedByUserId = null,
            Version = checked(current.Version + 1)
        };

        return Ok(next, actor, "SHIFT_OPENED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> PauseShift(
        PosShiftRecord current,
        ShiftActor actor,
        PauseShiftRequest request)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to pause a shift.");
        if (current.State != PosShiftState.Active)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot pause shift from state {current.State}.");

        var err = _policy.ValidatePauseShift(request);
        if (err is not null)
            return Fail(current, actor, 400, "PAUSE_VALIDATION_FAILED", err);

        var next = current with
        {
            State = PosShiftState.Paused,
            PauseReason = request.PauseReason.Trim(),
            PausedAtUtc = request.TimestampUtc ?? DateTimeOffset.UtcNow,
            Version = checked(current.Version + 1)
        };
        return Ok(next, actor, "SHIFT_PAUSED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> ResumeShift(
        PosShiftRecord current,
        ShiftActor actor)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to resume a shift.");
        if (current.State != PosShiftState.Paused)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot resume shift from state {current.State}.");

        var next = current with
        {
            State = PosShiftState.Active,
            PauseReason = null,
            PausedAtUtc = null,
            Version = checked(current.Version + 1)
        };
        return Ok(next, actor, "SHIFT_RESUMED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> InitiateClose(
        PosShiftRecord current,
        ShiftActor actor,
        InitiateCloseRequest request)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to initiate shift closeout.");
        if (current.State != PosShiftState.Active)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot initiate close from state {current.State}.");
        if (string.IsNullOrWhiteSpace(request.CloseReason))
            return Fail(current, actor, 400, "CLOSE_REASON_REQUIRED", "A structured close reason is required.");

        var next = current with
        {
            State = PosShiftState.ClosingBlindCount,
            CloseReason = request.CloseReason.Trim(),
            IsEmergencyOutage = request.IsEmergencyOutage,
            Version = checked(current.Version + 1)
        };
        return Ok(next, actor, "SHIFT_CLOSE_INITIATED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> SubmitBlindCount(
        PosShiftRecord current,
        ShiftActor actor,
        SubmitBlindCountRequest request)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to submit blind cash count.");
        if (current.State != PosShiftState.ClosingBlindCount)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Blind cash count is only accepted in ClosingBlindCount, not {current.State}.");

        var err = _policy.ValidateBlindCount(current, request);
        if (err is not null)
            return Fail(current, actor, 400, "BLIND_COUNT_VALIDATION_FAILED", err);

        var variance = checked(request.CountedCashCentavos - request.ComputedExpectedCashCentavos);
        var remitted = checked(request.CountedCashCentavos - request.RetainedFloatCentavos);

        var next = current with
        {
            State = PosShiftState.ClosingReconciliation,
            CountedCashCentavos = request.CountedCashCentavos,
            ExpectedCashCentavos = request.ComputedExpectedCashCentavos,
            CashVarianceCentavos = variance,
            RetainedFloatCentavos = request.RetainedFloatCentavos,
            RemittedCashCentavos = remitted,
            MetersDeferred = request.DeferEquipmentMeters,
            Version = checked(current.Version + 1)
        };
        return Ok(next, actor, "SHIFT_BLIND_COUNT_SUBMITTED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> RequestVarianceAuthorization(
        PosShiftRecord current,
        ShiftActor actor,
        RequestVarianceAuthorizationRequest request)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to request variance authorization.");
        if (current.State != PosShiftState.ClosingReconciliation)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot request variance authorization from state {current.State}.");
        if (!RequiresSupervisorVarianceAuthorization(current))
            return Fail(current, actor, 409, "VARIANCE_AUTHORIZATION_NOT_REQUIRED", "Variance is within policy tolerance or audit-only mode; finalize directly.");
        if (string.IsNullOrWhiteSpace(request.VarianceNote))
            return Fail(current, actor, 400, "VARIANCE_NOTE_REQUIRED", "An explanation note is required when requesting variance authorization.");

        var next = current with
        {
            State = PosShiftState.ClosingAuthorization,
            VarianceNote = request.VarianceNote.Trim(),
            Version = checked(current.Version + 1)
        };
        return Ok(next, actor, "SHIFT_VARIANCE_AUTHORIZATION_REQUESTED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> FinalizeClose(
        PosShiftRecord current,
        ShiftActor actor,
        FinalizeCloseRequest? request = null)
    {
        if (!actor.HasAnyRole(_policy.OperatorRoles))
            return Fail(current, actor, 403, "FORBIDDEN_ROLE", "Actor role is not authorized to finalize shift closeout.");
        if (current.State != PosShiftState.ClosingReconciliation)
            return Fail(current, actor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot finalize close from state {current.State}. Complete blind cash counting first.");
        if (RequiresSupervisorVarianceAuthorization(current))
            return Fail(current, actor, 409, "SUPERVISOR_AUTHORIZATION_REQUIRED", "Cash variance exceeds shop policy tolerance. Request supervisor authorization before closing.");

        var closed = BuildClosedRecord(current, actor.UserId, approverUserId: null, request?.TimestampUtc ?? DateTimeOffset.UtcNow);
        return Ok(closed, actor, "SHIFT_CLOSED");
    }

    public LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> AuthorizeAndFinalizeClose(
        PosShiftRecord current,
        ShiftActor supervisor,
        AuthorizeAndFinalizeRequest request)
    {
        if (!supervisor.HasAnyRole(_policy.SupervisorRoles))
            return Fail(current, supervisor, 403, "FORBIDDEN_SUPERVISOR_ROLE", "Only an authorized Owner, Supervisor, or Manager may approve cash variance closeouts.");
        if (current.State != PosShiftState.ClosingAuthorization)
            return Fail(current, supervisor, 409, "INVALID_LIFECYCLE_TRANSITION", $"Cannot authorize variance from state {current.State}.");
        if (string.IsNullOrWhiteSpace(request.ApprovalNote))
            return Fail(current, supervisor, 400, "APPROVAL_NOTE_REQUIRED", "Supervisor approval note is required.");

        var closed = BuildClosedRecord(current, closedByUserId: supervisor.UserId, approverUserId: supervisor.UserId, request.TimestampUtc ?? DateTimeOffset.UtcNow);
        return Ok(closed, supervisor, "SHIFT_VARIANCE_AUTHORIZED_AND_CLOSED");
    }

    private PosShiftRecord BuildClosedRecord(
        PosShiftRecord current,
        long closedByUserId,
        long? approverUserId,
        DateTimeOffset closedAtUtc)
    {
        var variance = current.CashVarianceCentavos ?? 0;
        var absVariance = variance == long.MinValue ? long.MaxValue : Math.Abs(variance);
        var summary = new PosShiftSummary(
            ShiftId: current.ActiveShiftId ?? 0,
            WorkstationName: current.WorkstationName ?? string.Empty,
            OpenedByUserId: current.OpenedByUserId ?? 0,
            ClosedByUserId: closedByUserId,
            VarianceApprovedByUserId: approverUserId,
            CloseReason: current.CloseReason ?? string.Empty,
            OpeningFloatCentavos: current.OpeningFloatCentavos,
            CountedCashCentavos: current.CountedCashCentavos ?? 0,
            ExpectedCashCentavos: current.ExpectedCashCentavos ?? 0,
            CashVarianceCentavos: variance,
            RemittedCashCentavos: current.RemittedCashCentavos ?? 0,
            RetainedFloatCentavos: current.RetainedFloatCentavos ?? 0,
            VarianceFlagged: absVariance > _policy.VarianceToleranceCentavos,
            MetersDeferred: current.MetersDeferred,
            OpenedAtUtc: current.OpenedAtUtc ?? closedAtUtc,
            ClosedAtUtc: closedAtUtc);

        return PosShiftRecord.InitialClosed() with
        {
            LastClosedSummary = summary,
            Version = checked(current.Version + 1)
        };
    }

    private LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> Ok(
        PosShiftRecord next,
        ShiftActor actor,
        string auditEvent) =>
        new(true, 200, null, null, auditEvent, next, BuildSnapshot(next, actor));

    private LifecycleTransitionResult<PosShiftRecord, PosShiftState, PosShiftAction, PosShiftProjection> Fail(
        PosShiftRecord current,
        ShiftActor actor,
        int status,
        string errorCode,
        string message) =>
        new(false, status, errorCode, message, null, current, BuildSnapshot(current, actor));
}
