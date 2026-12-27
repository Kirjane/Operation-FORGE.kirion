# Host Integration Map (`v1.0.0-supervised`)

This document maps how the canonical Kirjane Frontend Engineering Standard (`standards/frontend/`) binds cleanly into the unified Operation-FORGE host surfaces across **Antigravity, ChatGPT, Codex, and Claude Code**.

## Canonical Persona & Role Bindings
- **`Lucien` (`Kirion-Luci3n`, `antigravity-lucien.md`):** Authorized frontend engineer (`roles/code-writer.md` for mission-scoped UI work — specializing in frontend architecture, components, state management, and API integration), canonical owner/author of `standards/frontend/`, Principal Architect, PIO Inception lead, and explicit `Integration Writer` custodian.
- **`Iris` (`antigravity-iris.md`):** Authorized frontend engineer (`roles/code-writer.md` for mission-scoped UI work — specializing in visual systems, interaction design, responsive `320px–1440px` geometry, and WCAG 2.2 AA accessibility) applying `standards/frontend/` E1–E2 tiers.
- **Shared Frontend Authority Boundary (Specialization ≠ Exclusivity):** Both `Lucien` and `Iris` can implement complete authorized UI work within mission-owned frontend paths; neither receives unrestricted backend, production, or repository-wide write authority.
- **`Nox` (`antigravity-nox.md`):** Strictly read-only fresh-context Reviewer (`roles/reviewer.md`) auditing frozen exact-SHA UI candidates and visual evidence receipts.

## Deterministic Wiring
1. **Profile Binding:** `profiles/frontend_web.json` declares `standard_activation: "standards/frontend/activation.json"`, `required_standard_domains: ["evidence"]`, and required skills (`kirion-core`, `kirion-dispatch`, `kirion-frontend`, `kirion-design-engineering`, `kirion-test-engineering`).
2. **Automatic Cognition Routing:** `second-brain/tools/harness/lib/route.js` automatically attaches `profiles/frontend_web.json` and `standards/frontend/activation.json` (`required_domains: ["evidence"]`) whenever the `ui` signal is active.
3. **Lightweight Cross-Host Consumption Proof:** Run `python tools/forge_cli.py pack-digest --skills kirion-core,kirion-frontend,kirion-design-engineering --domains evidence` and record `skills_read`, `standard_domains_read`, and `pack_sha256` inside the shared PR Evidence Receipt (`BOOTSTRAP.md`).
4. **Mechanical UI Acceptance Gates:**
   - `python tools/forge_cli.py check-diff` flags newly added UI screen/component files with zero active import references (unmounted UI trap).
   - `python tools/forge_cli.py verify-evidence` enforces non-empty desktop and tablet/mobile screenshot references and rejects `SOURCE` or `MOCKED_UI` as live UI acceptance.
5. **Conceptual Hubs Preserved:** `standards/frontend/skill-adoption.md` binds conceptual UX/architecture notes inside `second-brain/mesh/` and `second-brain/planning/`, kept green by `python second-brain/tools/brain_health.py --check`.
