namespace Forge.OperationalLifecycle;

public enum OperationalSurface
{
    Locked,
    Unlocked,
    ProgressiveStep
}

public sealed record LifecycleGuardDecision(
    bool IsAllowed,
    int HttpStatusCode,
    string? ErrorCode,
    string? BlockedReason)
{
    public static LifecycleGuardDecision Allow() =>
        new(true, 200, null, null);

    public static LifecycleGuardDecision Deny(int httpStatusCode, string errorCode, string blockedReason) =>
        new(false, httpStatusCode, errorCode, blockedReason);
}

public sealed record LifecycleSnapshot<TState, TAction, TProjection>(
    string LifecycleId,
    TState CurrentState,
    string StateLabel,
    OperationalSurface OperationalSurface,
    bool BlindPhase,
    IReadOnlyList<TAction> AllowedActions,
    IReadOnlyDictionary<string, string> BlockedOperations,
    IReadOnlyList<string> RedactedFields,
    TProjection Data)
    where TState : struct, Enum
    where TAction : struct, Enum;

public sealed record LifecycleTransitionResult<TRecord, TState, TAction, TProjection>(
    bool IsSuccess,
    int HttpStatusCode,
    string? ErrorCode,
    string? Message,
    string? AuditEvent,
    TRecord Record,
    LifecycleSnapshot<TState, TAction, TProjection> Snapshot)
    where TState : struct, Enum
    where TAction : struct, Enum;
