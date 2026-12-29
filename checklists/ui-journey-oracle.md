# UI Journey & Visual Acceptance Oracle Checklist

Prevents backend-first fragmentation, unmounted screens, broken tablet/mobile layouts, and misleading financial/status displays (empirical lessons: Salryn Cafe Yza `#18`, `#39`; One Talibon `#21`).

## Mechanical Requirements (Enforced by `tools/forge_cli.py`)

When any PR modifies UI surfaces (`*.tsx`, `*.jsx`, `*.vue`, `*.svelte`, `*.blade.php`, `*.cshtml`, `*.razor`, `*.html`, `*.css`):

- [ ] **Mounted Entrypoint Verification:** Every new screen/component is imported and reachable from an active route/launcher (`forge_cli.py check-diff` checks for orphaned UI components).
- [ ] **Standards Loaded:** Applicable domains from `standards/frontend/activation.json` (always including `evidence`) are recorded in `skills_read` + `standard_domains_read` + `pack_sha256` inside the PR Evidence Receipt.
- [ ] **Real Operator Journeys Listed:** 3–5 concrete end-to-end operator tasks (e.g., *"Cashier rings item → splits tender → verifies exact change and printed receipt"*) are verified against the real running app, not static props alone.
- [ ] **Operational Lifecycle Coherence:** When the feature participates in an operational lifecycle (such as POS Shift / Cash Drawer), verify the full closed-to-closed loop against the live backend (`CLOSED` counter locked → validated open → active transactions → progressive blind closeout without leaking expected cash → reconciliation/policy handling → immutable summary → counter re-locked), including browser-refresh resumption per [standards/lifecycle/conformance-matrix.md](../standards/lifecycle/conformance-matrix.md).
- [ ] **Desktop + Tablet/Mobile Artifact Proof:** PR Evidence Receipt includes non-empty screenshot/trace artifact references at both desktop (`>=1280px`) and tablet/mobile (`<=768px` / `320px`) viewports (`forge_cli.py verify-evidence` downgrades missing artifacts to `NOT_RUN` and blocks `E5` UI acceptance).
- [ ] **Truthful Evidence Tier:** Declared strictly per `standards/frontend/acceptance-and-evidence.md` (`SOURCE`, `MOCKED_UI`, `DIST_PREVIEW_E2E`, `INTEGRATED_HOST`, `RELEASE_ENTITLED`, `PHYSICAL`). `SOURCE` or `MOCKED_UI` never satisfies live UI acceptance.
- [ ] **Accessibility & States:** Keyboard navigation, focus states, empty/loading/error/denied states, and WCAG 2.2 AA contrast verified on real rendered DOM.

## Four-Stage UI Acceptance Separation (Never Collapse — Empirical Lesson: `#39`)
1. **Technical Completion:** Code compiles, unit/API tests pass, no console errors.
2. **Functional Journey Completion:** End-to-end operator journeys execute cleanly against the real running backend and database.
3. **Product Experience Acceptance:** Desktop (`>=1280px`) and tablet/mobile (`<=768px`/`320px`) ergonomics, visual hierarchy, copy clarity, and WCAG 2.2 AA polish verified on real browser captures.
4. **Client DAT (Delivery Acceptance Testing):** Independent operator/client acceptance on target workflows — never self-awarded by an agent or implied by green unit tests.
