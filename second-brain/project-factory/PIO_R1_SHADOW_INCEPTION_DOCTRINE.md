# PIO-R1 Shadow-Mode Project Inception Doctrine (Experimental)

> **STATUS: EXPERIMENTAL / SHADOW MODE ONLY — NONBINDING OUTSIDE AUTHORIZED SHADOW TRIALS.**
>
> - This document is loaded **exclusively** when `inception_shadow: true` is explicitly enabled.
> - Ordinary OperationForge sessions do **not** load this file and continue following the authoritative baseline doctrine in `protocols/new-project.md`, `protocols/blocker.md`, `second-brain/project-factory/00–13`, and `templates/ADR.template.md` unchanged.
> - **Execution Authority:** `authority_granted: false`. Experimental inception readiness never grants code mutation or merge authority.

---

## 1. Five-Phase Dependency-Driven Inception Lifecycle (Non-Waterfall)

Phases are coverage areas, not a rigid waterfall; downstream discoveries may selectively reopen affected upstream predicates without restarting unaffected slices.

1. **Phase 1 — Intent, Scope & Applicability:** Inspect observable repository/parent source first; capture problem, actors, acceptance authority, MVP vs. parked scope; evaluate `risk.js` in shadow mode (`consequence_floors` + `unknown_obligations` + `early_constraint_summaries`).
2. **Phase 2 — Socratic Discovery & Feasibility:** Maintain an ordered open-decision table inside the active issue (`MEDIUM`) or Project Constitution (`HIGH`/`CRITICAL`); challenge contradictions via `08_BLUNT_REVIEW_MODE.md`; run isolated non-production bounded spikes for unverified critical premises; log blockers.
3. **Phase 3 — Architecture Selection & Tradeoffs (Only When ≥ 2 Alternatives Exist):** Apply the 6-step noncompensatory decision model in the ADR.
4. **Phase 4 — Verification & Delivery Planning:** Bind active requirements to applicable executable/observable acceptance oracles (reconciling obsolete legacy CI); add persistent install/upgrade/recovery plans **only** when those surfaces are touched.
5. **Phase 5 — Independent Challenge, Authorization & Bootstrap:** Emit an applicability-driven pointer-only Readiness Projection (`HIGH`/`CRITICAL` only, `authority_granted: false`), clear independent non-author challenge where applicable, and request a separate signed Technical Authority Forge implementation grant.

---

## 2. Evidence-First Socratic Discovery (No Graph Engine)

Before asking any stakeholder question, inspect observable source/runtime state and record facts as `OBSERVED_SOURCE`.

```text
| decision_id | question | depends_on | affects_slice | provenance | status |
```

- **Provenance tags:** `STAKEHOLDER_CONFIRMED`, `OBSERVED_SOURCE`, `SPIKE_MEASURED`, `AGENT_PROPOSED` (non-authoritative default — never satisfies a blocking obligation), `UNKNOWN_BLOCKING`.
- **Portfolio Profile Selection:** Select `STANDALONE_PRODUCT`, `EXISTING_REPO_MODULE`, or `SALRYN_FAMILY` explicitly — never hardcode Salryn defaults on unrelated projects.
- **Hard Stopping Rule:** Stop questioning immediately once all decisions affecting the active slice are resolved, scoped out, or non-blocking. Never interrogate about parked V2 scope.

---

## 3. Applicability-Driven Readiness & Subtraction

Obligations fire strictly by **actual touched surface and consequence**, never blindly by `HIGH`/`CRITICAL` label alone:

- **`LOW` (minor reversible fix, zero consequence floors, zero unknowns):** Verified source SHA + focused test oracle in existing issue comment only. Zero Constitution, ADR, or Readiness Projection.
- **`MEDIUM` (bounded feature):** Compact 5-line pointer block in existing issue/PR (scope, non-goals, reconciled oracle, zero open blockers). No separate Go/No-Go file.
- **`HIGH` / `CRITICAL`:** Pointer-only Readiness Projection (replacing narrative Go/No-Go prose; never duplicating parked scope or requirements):

```yaml
slice_id: "<slice>"
source_repo_sha: "<exact-sha>"
evaluation_mode: "PIO_SHADOW"
risk_mode: "HIGH | CRITICAL"
consequence_floors_fired: []
applicable_surfaces: []
pointers:
  issue_or_constitution: "<url-or-path>@<digest>"
  adr: "<path-or-N/A>"
  open_blockers: "<url-or-NONE>"
  acceptance_oracle: "<path-or-test-ref>"
  independent_challenge: "<nonauthor-review-ref-or-N/A>"
eligible_for_forge_handoff: false
authority_granted: false
```

---

## 4. Six-Step Noncompensatory Architecture Decision Model

Never use weighted ordinal sums or arbitrary measurement-percentage thresholds:

1. **Mandatory Constraint Screening (Noncompensatory):** Any candidate failing a hard requirement, safety/authority invariant, target constraint, or budget ceiling is `DISQUALIFIED`; `UNKNOWN` triggers a bounded spike.
2. **Evidence-Supported Dominance Elimination:** Eliminate candidates strictly dominated across relevant criteria with verified `[M]`/`[E]` evidence.
3. **Criterion-Level Tradeoff Comparison:** Side-by-side matrix with per-claim epistemic qualifiers (`[M]` Measured, `[E]` Estimated with range/basis, `[S]` Subjective with rationale/falsifier).
4. **Optional Calibrated Quantitative Aggregation:** Only on genuinely commensurable cardinal units (e.g., currency TCO, latency ms, RPO/RTO min).
5. **Sensitivity & Uncertainty Assessment:** Identify whether any `[E]`/`[S]` claim flips the choice pessimistically; spike only pivotal claims.
6. **Explicit Authority Judgment:** Technical Authority records unresolved tradeoffs, rejected options, residual risks, and revisit triggers.

---

## 5. Canonical Blocker Fields & Bounded Spike Contract

- **Blocker fields:** `id, project_id, slice_ids, detected_at, detected_by, statement, evidence_refs, evidence_status, root_cause_hypothesis, affected_requirement_ids, dependency_ids, earliest_discoverable_stage, severity, blocking, status, resolution_options, owner_authority, verification_required, resolution_evidence, accepted_risk_ref, supersedes`.
- **Bounded Feasibility Spike Contract:** `spike_id`, `hypothesis_tested`, `falsification_condition`, `isolated_environment` (disposable non-prod sandbox), `disposal_rule` (discard or cleanly rewrite after authorization; never promote spike code directly).

---

## 6. Strict Authority Separation

1. **Planning / Constitution Approval (`APPROVED`):** Authorizes discovery, planning, and isolated non-prod spikes only.
2. **Readiness Projection (`eligible_for_forge_handoff: true`, `authority_granted: false`):** Non-authoritative pointer certification only.
3. **Technical Authority Implementation Grant (Forge Authority / `ContractJournal`):** Sole boundary authorizing bounded source mutation.

---

## References (One-Way Grounding — Unreachable from Ordinary Sessions)

- Governed by [[05_AUTHORITY_AND_TRUTH]] (authority and truth invariants remain strictly unchanged).
