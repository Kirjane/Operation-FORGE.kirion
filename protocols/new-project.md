# New Project Protocol

A new project is allowed to be born Forge-managed. This protocol defines the canonical **five-phase, dependency-driven inception lifecycle** (consolidated with `second-brain/project-factory/00_PROJECT_INTAKE_PROTOCOL.md`).

Phases are coverage areas, not a rigid waterfall: downstream discoveries may selectively reopen upstream predicates without restarting unaffected slices.

## Five-Phase Inception Lifecycle

```text
ROLE CALL & OBSERVABLE SOURCE CHECK
  ↓
PHASE 1: INTENT, SCOPE & APPLICABILITY (risk-model.json + consequence floors)
  ↓
PHASE 2: SOCRATIC DISCOVERY & FEASIBILITY (ordered decision table + bounded spikes)
  ↓
PHASE 3: ARCHITECTURE SELECTION & TRADEOFFS (6-step ADR model when alternatives exist)
  ↓
PHASE 4: VERIFICATION & DELIVERY PLANNING (applicable oracles + target/recovery where touched)
  ↓
PHASE 5: INDEPENDENT CHALLENGE, AUTHORIZATION & BOOTSTRAP (Readiness Projection -> Forge Grant)
```

## Adaptive Depth (In-Place Risk Convergence)

Scale inception depth using Second Brain's existing `risk.mode` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) plus non-averageable `consequence_floors` and `unknown_obligations` in `second-brain/harness/config/risk-model.json`:

- **`LOW` (minor reversible correction):** Inspect observable source, define focused test oracle, proceed. No Project Constitution, ADR, or Readiness Projection.
- **`MEDIUM` (bounded feature):** Phase 1–2 (1–2 targeted frontier rounds), Phase 4 (reconciled acceptance oracle), compact 5-line pointer block in the existing issue/PR.
- **`HIGH` / `CRITICAL` (new module, complex integration, new product, or consequence-floor hit):** Full applicable Phases 1–5. Obligations (persistent upgrade, recovery rehearsal, multi-option ADR, negative-auth oracle) activate **only** when their actual surface or consequence is present or `UNKNOWN`.

## Digestion & Authority Boundary

The Maintainer remains in deliberate discovery/digestion until the active slice is safely and meaningfully decidable. Do not lock architecture on unverified critical premises or start speculative code before explicit Technical Authority authorization.

Planning/Constitution approval (`APPROVED`) authorizes discovery, phase planning, and isolated non-production spikes only. Code mutation requires a separate signed Technical Authority Forge implementation grant.