# Project Inception & Unified Intake Protocol

This protocol is the **single intake router** for every Operation-FORGE engineering task — greenfield or brownfield, small fix or major architecture. It replaces fragmented entry flows across `protocols/new-project.md`, `protocols/reconnaissance.md`, and legacy project-factory checklists.

> **Authority boundary:** Planning, inception readiness, and Second Brain intake classify risk and scope (`authority_granted: false`). Source mutation and merge authority still require explicit Forge handoff and Engineer acceptance under [AGENTS.md](../AGENTS.md).

---

## 1. Unified Intake Matrix (`Origin × Work Mode × Risk`)

Before writing code, classify **three orthogonal dimensions** from directly observed Git/runtime state (never from chat memory):

1. **Codebase Origin:**
   - **`GREENFIELD`** — New repository or empty module; runs full Discovery before locking architecture.
   - **`BROWNFIELD`** — Existing repository; starts **read-only** via [reconnaissance.md](reconnaissance.md) (R0–R3) before proposing changes. An already-nested Forge repository does **not** require re-nesting when a fresh chat starts.
2. **Work Mode:** `DISCOVERY` | `IN_FLIGHT` | `MAINTENANCE` | `RECOVERY` | `PAUSED`.
3. **Applicability & Risk Class (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`):**
   - Determined by **actual touched surfaces and consequence floors** (never arbitrary averaging). Any task touching money/ledger, auth/tenant isolation, destructive migrations, persistent installers/ACLs, or secrets triggers a mandatory **`HIGH` or `CRITICAL` consequence floor** (enforced mechanically by `second-brain/tools/harness/lib/risk.js`).

---

## 2. Risk-Proportional Execution Path (Non-Waterfall)

Obligations fire strictly by **actual touched surface and consequence**:

| Risk Class | Trigger Criteria | Required Intake & Artifacts | Execution & Verification |
| :--- | :--- | :--- | :--- |
| **`LOW`** | Minor, reversible change; zero consequence floors; zero blocking unknowns. | Verified repo, branch, exact 40-char SHA, and focused test oracle in the active issue/PR. **Zero Constitution, ADR, or MCP bootstrap required.** | `AGENTS.md` + live `forge_guard.py` + exact test output (`E0`–`E7`). |
| **`MEDIUM`** | Bounded feature, UI slice, or multi-file refactor without money/auth/persistent-deploy risk. | **5-line Scope & Oracle Block** in the issue/PR (goal, non-goals, touched surfaces, reconciled acceptance oracle, zero open blockers). Load 2–4 applicable skills from `.agents/skills/` (+ `standards/frontend/` if UI touched). | Guarded implementation (`Jane` / `Iris` / `Lucien`) + `tools/forge_cli.py check-diff` & `verify-evidence` + fresh-context `Nox` review + `Maintainer` closeout (`.forge/LESSONS.md` candidate or `NO_LESSON_EXTRACTED`). |
| **`HIGH` / `CRITICAL`** | Financial/ledger, auth/RBAC/tenant, schema migration, persistent deployment/ACL, multi-surface architecture, or unresolved blocking unknowns. | Run Second Brain `intake` + `bootstrap` (Node MCP or `node second-brain/tools/harness/cli.js intake --intent "..."`; `<=32 KB` compacted context) + load **all** `required_skills` from every matched `profiles/*.json` (plus `kirion-api`, `kirion-security`, and `kirion-test-engineering` as applicable) + **5-Phase Inception below** (`Lucien` Socratic discovery & 6-Step Noncompensatory ADR when `>=2` alternatives exist) + Pointer-Only Readiness Projection. | Guarded implementation + **Bounded Test Writer** (`tests/**` lease via `forge_cli.py check-diff` when independent tests are required) + UI Journey / Persistent-Deploy / Anti-Stale-Test mechanical evidence gates + fresh-context read-only `Nox` review + Engineer merge + `.forge/*.md` update. |

---

## 3. Five-Phase Dependency-Driven Inception (`HIGH` / `CRITICAL` or `GREENFIELD`)

Phases are coverage areas, not a rigid waterfall; downstream discoveries selectively reopen only affected upstream decisions:

1. **Phase 1 — Intent, Scope & Applicability:** Observe target repo/runtime first (`OBSERVED_SOURCE`); capture problem, real operators, acceptance authority, MVP vs. parked scope; evaluate consequence floors & unknown obligations (`risk.js`).
2. **Phase 2 — Evidence-First Socratic Discovery & Feasibility:** Maintain an ordered open-decision table inside the active issue or Constitution; challenge contradictions bluntly; run isolated disposable non-prod spikes for unverified critical premises; stop questioning immediately once active-slice blockers are resolved.
3. **Phase 3 — Architecture Selection (Only When `>=2` Viable Alternatives Exist):** Apply the 6-step noncompensatory decision model in an ADR (`templates/ADR.template.md`).
4. **Phase 4 — Verification & Delivery Planning:** Bind active requirements to discriminating executable/observable oracles (reconciling stale legacy tests via [anti-stale-test-review.md](../checklists/anti-stale-test-review.md)); attach [ui-journey-oracle.md](../checklists/ui-journey-oracle.md) for UI work and [persistent-deployment.md](../checklists/persistent-deployment.md) whenever migrations/installers/ACLs change.
5. **Phase 5 — Independent Challenge & Forge Handoff:** Emit the Pointer-Only Readiness Projection (`authority_granted: false`), clear independent `Nox` challenge where applicable, and obtain explicit Technical Authority implementation authorization before mutating source.

### Evidence-First Socratic Discovery Table

```text
| decision_id | question | depends_on | affects_slice | provenance | status |
```

- **Provenance tags:** `STAKEHOLDER_CONFIRMED`, `OBSERVED_SOURCE`, `SPIKE_MEASURED`, `AGENT_PROPOSED` *(non-authoritative default — never clears a blocking obligation)*, `UNKNOWN_BLOCKING`.
- **Portfolio Profile:** Select `STANDALONE_PRODUCT`, `EXISTING_REPO_MODULE`, or an explicit product family — never inherit `examples/empirical/` assumptions onto unrelated projects.

### Pointer-Only Readiness Projection (`HIGH` / `CRITICAL`)

```yaml
slice_id: "<slice>"
source_repo_sha: "<40-char-sha>"
risk_mode: "HIGH | CRITICAL"
consequence_floors_fired: []
applicable_surfaces: []
pointers:
  issue_or_constitution: "<url-or-path>@<sha>"
  adr: "<path-or-N/A>"
  open_blockers: "<url-or-NONE>"
  acceptance_oracle: "<path-or-test-ref>"
  independent_challenge: "<nonauthor-review-ref-or-N/A>"
eligible_for_forge_handoff: false
authority_granted: false
```

---

## 4. Six-Step Noncompensatory Architecture Decision Model

Never use arbitrary weighted ordinal sums:

1. **Mandatory Constraint Screening:** Any option failing a hard requirement, security/authority invariant, target constraint, or budget ceiling is `DISQUALIFIED`; `UNKNOWN` triggers a bounded disposable spike.
2. **Evidence-Supported Dominance Elimination:** Drop options strictly dominated across criteria backed by `[M]` Measured or `[E]` Estimated evidence.
3. **Criterion-Level Tradeoff Comparison:** Side-by-side matrix tagged `[M]` Measured, `[E]` Estimated (with range/basis), or `[S]` Subjective (with falsifier).
4. **Optional Calibrated Quantitative Aggregation:** Only on commensurable cardinal units (currency TCO, latency ms, RPO/RTO).
5. **Sensitivity & Uncertainty Check:** Spike only pivotal `[E]`/`[S]` assumptions that could flip the choice.
6. **Explicit Authority Judgment:** Technical Authority records chosen option, rejected alternatives, residual risks, and revisit triggers in the ADR.

---

## 5. Bounded Feasibility Spike Contract

A spike tests one falsifiable hypothesis inside a disposable non-production sandbox and must declare `spike_id`, `hypothesis_tested`, `falsification_condition`, `isolated_environment`, and `disposal_rule` (discard or cleanly rewrite under authorized handoff; never promote spike code directly).

---

## Related Protocols
- Brownfield read-only investigation: [reconnaissance.md](reconnaissance.md)
- Greenfield repository establishment checklist: [new-project.md](new-project.md)
- Blocker escalation: [blocker.md](blocker.md)
- Writer execution: [writer-execution.md](writer-execution.md)
