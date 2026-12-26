---
name: kirion-frontend
description: Build clean responsive UI and accessible navigation with client-authoritative visual references, truthful data states and unchanged backend permission controls.
---

# Frontend quality
Follow the client's approved IA, visual references, routes and data contract. For real systems, never invent factual text, maps, records, counts or unauthorized destinations. For an **explicitly authorized static showcase**, clearly labeled fictional sample records, counts, status histories and simulated role views are permitted; identify official-looking documents as SAMPLE / INVALID. Never present a mock as live data, real login, ecclesiastical approval or backend permission enforcement. Build clear hierarchy, responsive layout, keyboard/focus contrast and truthful loading/error/empty/permission states.
Preserve **actual server authorization where it exists**, even when visible menu items change; a simulated role switch is not authorization. Inspect desktop/mobile breakpoints and browser screenshots; test real permitted/denied routes where authentication exists, or demonstration navigation/role affordances where it does not. Check overflow, focus, active navigation, accessibility and browser errors. A polished mock is not production acceptance. Prefer the smallest reviewable change; do not opportunistically add backend/business rules.

## Frontend engineering standard
For either Lucien or Iris under an assigned frontend mission, require the pinned `standards/frontend/activation.json` declaration and `standards/frontend/README.md`. Select explicit domain IDs from the mission task (design, interaction, architecture, integration, evidence, diagnosis, research, civic, transactional); evidence is mandatory, other domains task-driven. The generic loader verifies exact bytes, budgets and actual consumption; do not silently fall back to a moving branch or call selected files loaded. See the entrypoint for discovery, craft, complete mounted vertical slices, reliable live integration and visual acceptance. Missing required sources block live activation; no new authority is granted by skill content.

## Input Parsing & Async UI Resilience
- Never use `parseInt()` on user-entered monetary amounts, minor-unit cents, or quantities (it silently truncates trailing non-digits such as `"12abc"` to `12`). Validate with strict numeric parsing (`Number()` + `Number.isSafeInteger()` or strict regex conversion to exact integer minor units) before submitting.
- Guard async refresh/reconciliation fetches with a monotonic request-sequence counter or `AbortController` so slower out-of-order responses never overwrite newer UI state, and lock submit controls while mutations are in flight.

## Boundary With `kirion-design-engineering`
- `kirion-frontend` owns information architecture, mounted-route truth, and `standards/frontend/activation.json` routing.
- Load `kirion-design-engineering` alongside this skill for WCAG 2.2 AA geometry, 320px-1440px responsiveness, focus management, and reduced-motion polish.
