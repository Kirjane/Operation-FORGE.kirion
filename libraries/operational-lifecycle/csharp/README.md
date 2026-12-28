# Forge.OperationalLifecycle (C# / .NET 10)

Zero-dependency .NET 10 shared library enforcing backend-owned operational lifecycles across Kirjane POS, cash-drawer, and ledger applications.

## What It Enforces
- **Locked-by-default counter:** `GuardOperation` denies orders, payments, payouts, and spoilage (`409 Conflict`) whenever state is `Closed`, `Paused`, `ClosingBlindCount`, `ClosingReconciliation`, or `ClosingAuthorization`.
- **Validated opening:** `OpenShift` validates workstation, non-negative opening float, role authorization (`403`), and app-specific policy checks (e.g., opening equipment/copier meters) before unlocking to `Active`.
- **Server-enforced blind cash barrier:** `BuildSnapshot` and `PosShiftProjection` physically omit `ExpectedCashCentavos` and `CashVarianceCentavos` during `Active`, `Paused`, and `ClosingBlindCount`, revealing them only after `SubmitBlindCount` commits durably to `ClosingReconciliation`.
- **Pluggable business policy (`IPosShiftPolicy`):** Supports both `AuditAndFlag` (low-bureaucracy MSME mode) and `SupervisorApprovalRequired` (routes variances exceeding tolerance through `ClosingAuthorization`), plus custom equipment meter and emergency deferral policies.
- **Deterministic re-lock:** Finalizing close atomically produces an immutable `PosShiftSummary` and returns state to `Closed`, immediately re-locking operational commands.

## Running Verification Tests
```powershell
dotnet test libraries/operational-lifecycle/csharp/Forge.OperationalLifecycle.sln -c Release
```
