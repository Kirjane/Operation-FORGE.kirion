# Project Intake Protocol

Use when Kirch proposes a new project, product, module, skin, or consequential feature. Aligned directly with `protocols/new-project.md` (single canonical five-phase inception sequence — no duplicate intake workflow).

Do not implement before explicit Technical Authority implementation authorization.

## Five-Phase Intake Flow

1. **Phase 1 — Intent, Scope & Applicability:** Inspect observable source/parent state first; hypothesize narrow V1, first user, daily workflow, include/exclude/parked scope; evaluate existing `risk-model.json` (`consequence_floors` + `unknown_obligations`); run cost-free dependency scan.
2. **Phase 2 — Socratic Discovery & Feasibility:** Resolve only material open decisions blocking the active slice via `01_HYPOTHESIS_ENGINE.md` and `12_QUESTIONNAIRE_TEMPLATE.md`; challenge contradictions via `08_BLUNT_REVIEW_MODE.md`; run isolated bounded spikes for unverified critical premises; log blockers in `protocols/blocker.md`.
3. **Phase 3 — Architecture Selection & Tradeoffs:** When ≥ 2 viable options exist, evaluate via the 6-step Decision-Support Model in `templates/ADR.template.md`.
4. **Phase 4 — Verification & Delivery Planning:** Bind active requirements to applicable executable/observable acceptance oracles (reconciling legacy CI); add persistent install/upgrade/recovery plans only when those surfaces are touched.
5. **Phase 5 — Independent Challenge & Authorization:** Emit applicability-driven Readiness Projection (`13_GO_NO_GO_TEMPLATE.md`, `HIGH`/`CRITICAL` only, `authority_granted: false`), clear non-author review where applicable, and request separate Technical Authority implementation authorization (`07_APPROVAL_GATE_PROTOCOL.md`).

## Required Output (Scaled by Applicability)

- `LOW`: Existing issue/task comment (verified source SHA + focused test oracle) only.
- `MEDIUM`: Compact pointer block in existing issue/PR (scope, non-goals, reconciled oracle, zero open blockers).
- `HIGH` / `CRITICAL`: Project Constitution + ordered open-decision table + ADR (when alternatives exist) + applicable oracle/delivery pointers + Readiness Projection (`authority_granted: false`).

No code before separate Technical Authority implementation authorization.
