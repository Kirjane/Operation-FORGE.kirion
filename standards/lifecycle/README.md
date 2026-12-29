# FORGE Operational Lifecycle Engineering Standard

**Status:** Canonical v1.0 standard for transactional and multi-step operational applications across the Kirjane repository fleet (`Operation-FORGE.kirion`).  
**Controlling Principle:** [Core Principle #11 — Operational Coherence Outranks Feature Existence](../../doctrine/core-principles.md).

## 1. Purpose

A feature is not complete just because its UI and API endpoints exist. A POS counter, shift drawer, lending collector, kitchen queue, or inventory reconciliation feature is complete only when its **entire operational lifecycle** — backend-owned state transitions, locked/unlocked boundaries, authorization, progressive information barriers, interruption recovery, auditability, and end-to-end operator journey — works as one coherent system.

## 2. Non-Negotiable Architectural Invariants

1. **Backend Owns Lifecycle Truth (`MUST`):** Only the server and database own the active lifecycle state, valid transitions, and operational guards. Calling a protected mutation (such as creating an order, taking a payment, or recording a drawer payout) outside its allowed states `MUST` fail closed on the backend (`409 Conflict` or `403 Forbidden`), regardless of frontend state.
2. **State-Driven Frontend Guidance (`MUST`):** The frontend `MUST NOT` maintain shadow lifecycle booleans (`isShiftOpen`, `canSeeExpectedCash`). It renders from a backend-supplied **Lifecycle Snapshot** (`currentState`, `operationalSurface`, `allowedActions`, `blockedReasons`, `nextStep`) and guides the operator cleanly through the next valid action.
3. **Server-Enforced Information Barriers (`MUST`):** During blind phases (such as `CLOSING_BLIND_COUNT`), sensitive comparison fields (such as `expected_cash_centavos` and `cash_variance_centavos`) `MUST` be omitted/redacted from API responses until the blind count commits durably to storage. Hiding a field with CSS while still returning it in JSON is a **blocking defect**.
4. **Progressive Workflow Durability & Resumption (`MUST`):** Multi-step workflows (`CLOSING_BLIND_COUNT → CLOSING_RECONCILIATION → [CLOSING_AUTHORIZATION] → CLOSED`) `MUST` persist state server-side so browser refresh, LAN dropout, or power outage resumes cleanly at the exact persisted step without double-counting or unlocking the counter.
5. **Deterministic Re-Lock on Close (`MUST`):** Finalizing a shift/session `MUST` atomically persist the immutable summary, write an append-only audit event, and transition back to `CLOSED`, immediately re-locking operational mutations until a newly validated shift opens.
6. **Policy Injection Without Forking the State Machine (`SHOULD`):** Core lifecycle transitions stay consistent across repositories, while individual apps configure typed **Business Policies** (variance thresholds, low-bureaucracy audit flags vs. supervisor PIN approval, optional equipment/printer meters, break rules, and terminal scoping).

## 3. Progressive Loading Map

| Trigger | Read / Use | Output |
|---|---|---|
| Designing a new POS/shift/queue lifecycle | [POS Shift Blueprint](blueprints/pos-shift-lifecycle.json) + [JSON Schema](../../schemas/operational-lifecycle.schema.json) | Validated app lifecycle spec |
| Implementing C# / .NET 10 backend guards | [C# Shared Library](../../libraries/operational-lifecycle/csharp/README.md) | Engine + typed policy + API snapshot |
| Implementing React / TypeScript state-driven UI | [TypeScript Shared Library](../../libraries/operational-lifecycle/typescript/README.md) | Snapshot selectors + step router |
| Writing tests or reviewing a candidate | [Conformance Matrix](conformance-matrix.md) + `forge_cli.py validate-lifecycle` | Verified full-loop & negative tests |

## 4. Machine-Readable Validation

Every repository adopting a lifecycle specification validates it mechanically via:

```bash
python tools/forge_cli.py validate-lifecycle path/to/lifecycle.json
```

The validator checks JSON Schema conformance, state reachability from `initial_state`, closed-loop re-lock integrity, locked-state operational guards, and blind-phase redaction safety (blocking any field listed in `redacted_fields` from appearing in `visible_fields` during a blind phase).
