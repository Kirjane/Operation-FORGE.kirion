# Operational Lifecycle Conformance Test Matrix

Every application implementing a FORGE Operational Lifecycle (`POS Shift`, `Cash Drawer`, `Production Queue`, `Lending Collector`) **MUST** prove all applicable cases below with automated backend integration tests and live end-to-end UI verification before acceptance.

## 1. Mandatory Backend & State-Machine Tests

| Case ID | Scenario | Expected Backend Behavior |
| :--- | :--- | :--- |
| **LC-01** | Mutate counter/payment/payout while `CLOSED` | Rejects with `409 Conflict` and structured `blockedReason`; zero DB writes |
| **LC-02** | Open shift missing required inputs (e.g., invalid workstation, negative float, missing required meters) | Rejects with `400 Bad Request` / `422`; remains `CLOSED` |
| **LC-03** | Open shift with valid inputs + idempotency key replay | Transitions `CLOSED -> ACTIVE`; exact replay returns identical shift without duplicate rows |
| **LC-04** | Pause shift (`ACTIVE -> PAUSED`) and attempt counter mutation | Counter mutation fails with `409 Conflict`; `RESUME_SHIFT` unlocks back to `ACTIVE` |
| **LC-05** | Initiate close (`ACTIVE -> CLOSING_BLIND_COUNT`) and inspect API snapshot | Counter locks immediately (`409` on orders/payments); `expected_cash_centavos` and `cash_variance_centavos` are **absent/null** in JSON payload |
| **LC-06** | Attempt to skip blind count and call `FINALIZE_CLOSE` directly from `ACTIVE` or `CLOSING_BLIND_COUNT` | Rejects with `409 Conflict` (`INVALID_LIFECYCLE_TRANSITION`) |
| **LC-07** | Submit blind count (`CLOSING_BLIND_COUNT -> CLOSING_RECONCILIATION`) | Persists counted denominations; **now** reveals `expected_cash_centavos` and `cash_variance_centavos`; counter remains locked |
| **LC-08** | Variance policy branching (`AUDIT_AND_FLAG` vs `SUPERVISOR_APPROVAL_REQUIRED`) | Under `AUDIT_AND_FLAG`, allows direct `FINALIZE_CLOSE` with immutable variance audit; under `SUPERVISOR_APPROVAL_REQUIRED` when `abs(variance) > tolerance`, blocks direct finalize (`409`) and routes to `CLOSING_AUTHORIZATION` |
| **LC-09** | Unauthorized role attempts restricted transition (e.g., non-supervisor authorizing variance) | Rejects with `403 Forbidden`; state remains unchanged |
| **LC-10** | Finalize close (`-> CLOSED`) and immediately attempt new counter sale | Emits immutable shift summary + audit log; subsequent counter sale fails immediately with `409 Conflict` (re-locked) |
| **LC-11** | Concurrent double-close or double-open race | Serialized transaction (`BEGIN IMMEDIATE` / row lock) ensures exactly one succeeds and duplicate fails cleanly (`409`) |

## 2. Mandatory Frontend & Operator Journey Tests

| Case ID | Scenario | Expected UI Behavior |
| :--- | :--- | :--- |
| **UI-LC-01** | Open Counter while `CLOSED` | Operational cart/tender controls are disabled/hidden behind a clear **Register Closed** state guiding the cashier directly to **Start Shift** |
| **UI-LC-02** | Complete progressive closeout wizard | Blind denomination entry shows zero expected-cash hint; reconciliation step displays exact variance and summary only after blind count submits |
| **UI-LC-03** | Browser reload mid-close (`CLOSING_BLIND_COUNT` or `CLOSING_RECONCILIATION`) | Reload hydrates directly from server lifecycle snapshot and resumes at the exact persisted closing step while keeping the counter locked |
| **UI-LC-04** | Full closed-to-closed journey | `CLOSED -> Open Shift -> Ring Sale -> Pause/Resume -> Blind Close -> Print/View Summary -> Verify Counter Re-Locked` observed end to end |
