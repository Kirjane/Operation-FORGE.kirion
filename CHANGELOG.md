# Changelog

All material changes to KIRION Forge doctrine, roles, protocols, templates, evaluations, and tooling are recorded here.

## Unreleased — FORGE Operational Lifecycle Engine (`feat/operational-lifecycle-engine`)

### Added
- **Core Principle #11 — Operational Coherence Outranks Feature Existence (`doctrine/core-principles.md`, `checklists/acceptance.md`, `checklists/ui-journey-oracle.md`, `profiles/high_integrity.json`):** Establishes that a feature is complete only when its entire operational lifecycle, backend-owned state transitions, authorization, progressive information barriers, failure/interruption handling, and end-to-end operator journey are implemented and verified.
- **Canonical Lifecycle Standard, Schema & POS Shift Blueprint (`standards/lifecycle/`, `schemas/operational-lifecycle.schema.json`):** Adds machine-readable `operational-lifecycle.schema.json`, `standards/lifecycle/{README.md,activation.json,conformance-matrix.md}`, and reference `standards/lifecycle/blueprints/pos-shift-lifecycle.json` (`CLOSED → ACTIVE ⇄ PAUSED → CLOSING_BLIND_COUNT → CLOSING_RECONCILIATION → [CLOSING_AUTHORIZATION] → CLOSED`) with pluggable business-policy hooks.
- **Mechanical CLI Validator (`tools/forge_cli.py validate-lifecycle` + `tools/forge_check.py`):** Validates JSON Schema conformance, state reachability, closed-loop re-lock integrity, locked-surface operational guards, and server-enforced blind-phase field redaction, backed by positive and negative unit tests in `tools/test_forge_cli.py`.
- **Shared Reusable Fleet Libraries (`libraries/operational-lifecycle/`):** Zero-external-dependency **C# / .NET 10** (`Forge.OperationalLifecycle` + xUnit conformance suite) and **TypeScript** (`@forge/operational-lifecycle` + Node test suite) libraries enforcing backend-owned transitions, blind cash barriers, pluggable `IPosShiftPolicy` variance/meter rules, and state-driven UI view-model derivation.

## v1.0.2 — Host-Agnostic CI Enforcement Choke Point

### Enforced & Clarified
- **Mandatory PR-Body Evidence Receipt Gate (`tools/forge_cli.py verify-pr-receipt` + `.github/workflows/forge-validate.yml`):** Extracts a single fenced ```` ```json forge-evidence-receipt ```` block from the PR description (via `PR_BODY` environment variable, safe from shell injection), binds `candidate_sha == pull_request.head.sha` and `base_sha == pull_request.base.sha` (never the synthetic merge commit), and fails closed on missing, malformed, ambiguous, or mismatched receipts.
- **Strict `--risk HIGH` CI Diff Gate:** `.github/workflows/forge-validate.yml` runs `tools/forge_cli.py check-diff --base "$PR_BASE_SHA" --head "$PR_HEAD_SHA" --risk HIGH` so production-code changes without test diffs and net deleted test assertions hard-fail CI.
- **Honest Handback Default (`handback.js`):** Default omitted `.forge/LESSONS.md` memory standing changed from `VERIFIED` to `HYPOTHESIS` (distinct from `AGENT_PROPOSED` discovery provenance in `protocols/project-inception.md`); human PR review promotes `HYPOTHESIS` → `VERIFIED`.
- **Honest Claude Code Hook Boundary (`BOOTSTRAP_CODEX.md`):** Documented that `forge_guard.py`'s CLI output currently emits Antigravity's `{"decision": ...}` schema and must not be wired as a live Claude Code `PreToolUse` blocking hook until a human-authorized update adds Claude Code's `hookSpecificOutput` wire format.

## v1.0.1 — Integrity and Continuity Correction (`a417df6543630803eae8dd2905f6ff4e3349f03a`)

### Fixed & Hardened
- **Cognition Safety (`COG-01` / `COG-02`):** Blocked `risk_overrides` from lowering `signal_minimums` or bypassing `CRITICAL`/`HIGH` floors (`risk.js`), protected inferred safety signals from caller `false` suppression (`classify.js`), failed closed on malformed scalar `signals`/`risk_overrides`/`repository` (`intake.js`), and propagated `throughStage` during `evaluateTask` (`runtime.js`).
- **FCI Integrity (`#1` / `#3`):** Restored `feature-context.schema.json`, `claim-provenance.schema.json`, `FEATURE_CONTEXT_PROVENANCE` gate, `requireFeaturePolicy` enforcement, and 34 FCI-M02 + FCI-M01/COG-01 regression tests wired into `tools/entity_check.py`.
- **Execution Continuity (`#42`):** Wired `handback` subcommand (`formatLessonHandback`) into `second-brain/tools/harness/cli.js` with end-to-end CLI continuity & threat-blocking tests.
- **Frontend Role Parity (`#31`):** Restored shared `Lucien` and `Iris` frontend `roles/code-writer.md` authority (specialization without exclusivity; neither receives unrestricted backend or repo-wide permissions) and fixed pre-V2 paths in `standards/frontend/skill-adoption.md`.
- **Guardrails, CI Rail & Docs:** Hardened `forge_guard.py` against `git update-ref`, mutating GitHub API `curl`/`Invoke-RestMethod` calls, and self-edits to `forge_guard.py`, `hooks.json`, and `.forge/AUTHORITY.md`; added `TEST_ASSERTION_DELETED` detection to `tools/forge_cli.py check-diff`; wired PR `check-diff` & optional receipt check into `.github/workflows/forge-validate.yml`; added `#40` Supported Target Contract and `#11` Project Stack Decision templates; updated `#18`/`#39` checklists; restored NousResearch/Hermes MIT attribution in `.forge/THIRD_PARTY_NOTICES.md`; removed stale Notion/MCP/project-factory doc references and orphaned `notion-semantic-snapshot.schema.json`; enriched Second Brain semantic naming guides (`#27`).

## v1.0.0-supervised (`edfb2854b0c53c21b11a36578569e5170a2da7d4`)

### Consolidated & Shipped (PR #49)
- Unified All-in-One Monorepo architecture (`release/forge-supervised-r1`) archiving legacy convergence experiments on immutable tag `archive/convergence-2026-12` (`86238cd6eb86aafa9477535014fab3e46a5573c7`).
- Single-source root constitution (`AGENTS.md`, `SYSTEM_BOUNDARY.md`, `EVIDENCE_CROSSWALK.md`, `ENTITY_MANIFEST.json`), 5 formal `roles/`, 5 Kirion delivery personas, unified `protocols/project-inception.md`, and risk-proportional skill loading across 32 flat skills in `.agents/skills/`.
- Dual-host Antigravity/Claude Code `PreToolUse` `forge_guard.py`, pure-stdlib `tools/forge_cli.py`, shared `security/secret-patterns.json`, and split-job CI (`forge-core-gate` + path-filtered `wiki-hygiene`).
- Git-only Node.js Second Brain cognition harness (`second-brain/tools/harness/`), 7-tool stdio MCP server, ephemeral `.forge/` BM25 recall with Git `VERIFIED -> STALE` decay, and single validated Obsidian vault (`0` errors, `0` orphans).

## Unreleased — Genesis

### Established

- Repository Genesis authority.
- KIRION Forge project identity.
- Maintainer-governed, durable-memory, sandbox-first operating model.
- Core principle that agents are ephemeral while authority, evidence, and project memory are durable.
- Initial agent constitution.
- Canonical Forge terminology.

### Genesis policy

Genesis is intentionally constructed in coherent waves. History should remain visible rather than being rewritten into a fictional perfect first state.
