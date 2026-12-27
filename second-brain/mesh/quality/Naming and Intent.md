---
type: concept
domain: quality
status: ACTIVE
authority: knowledge
---
# Naming and Intent

Names encode domain meaning, authority, state, units, lifecycle, and side effects. Good naming reduces the amount of invisible context required to understand code and makes incorrect combinations easier to notice.

## Canonical Rule (Root `AGENTS.md`)
Permanent code, routes, schemas, selectors, tests, and active docs must be named for stable domain/engineering responsibility — **never** temporary delivery-phase, sprint, wave, benchmark, mission, repair-round, issue-number, or persona identifiers. Preserve existing public/persisted wire contracts unless migration is explicitly authorized.

### Concrete Examples
- **Avoid:** `w5_ui_handler.ts`, `r2_payment_fix.py`, `benchmark_c_test.mjs`, `issue_42_patch()`, `jane_helper.cs`.
- **Prefer:** `checkout_receipt_renderer.ts`, `idempotent_payment_settlement.py`, `ephemeral_memory_recall.test.mjs`, `enforce_risk_floor()`, `reconcile_tender_totals.cs`.
- **Units & Side Effects:** Encode units (`amount_cents`, `timeout_ms`, `max_bytes`) and side effects (`validateOnly` vs `persistPayment`) explicitly.

## Local neighborhood
- [[mesh/quality/Code Quality System]]
- [[mesh/quality/Readability]]
- [[mesh/quality/Reviewability]]
- [[mesh/quality/Maintainability]]
- [[mesh/quality/Stable Interface]]
