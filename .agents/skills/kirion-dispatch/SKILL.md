---
name: kirion-dispatch
description: Choose the minimum relevant Kirion specialist skills and recognize when a one-off disposable task skill would reduce confusion without creating new governance.
---

# Skill dispatcher
Start with `kirion-core`. Use `kirion-session-host` when the task executes in a ChatGPT GitHub-connected worker conversation. Size skill loading **proportionally to risk** (see `.agents/skills/catalog.json` and `profiles/*.json`):
- `LOW`: 1–2 applicable specialists.
- `MEDIUM`: 2–4 applicable specialists.
- `HIGH` / `CRITICAL`: load **all** `required_skills` declared by every matched profile in `profiles/*.json`, plus `kirion-api`, `kirion-security`, and `kirion-test-engineering` whenever HTTP endpoints, authentication/authorization, monetary/retained-state mutations, or automated test suites are touched.

Core workflow specialists:
- `kirion-cognition`: source and decision reconstruction, stale memory and conflicting authority.
- `kirion-worker`: implementing quality code; `kirion-architecture`: new design/interface boundaries; `kirion-debug`: root cause.
- `kirion-business-logic`: money, stock, procurement, account settlement, documents and workflow invariants.
- `kirion-security`: auth/privacy/retained state/irrevocable actions.
- `kirion-qa`: actual tests, browser, database and print QA; `kirion-review`: independent frozen-SHA judgment.
- `kirion-frontend`: UI/navigation/accessibility; `kirion-integrator`: collision/ancestry/integration.
- `kirion-runtime`: installation, offline, server and recovery; `kirion-evidence`: precise reports.

Cross-cutting & stack specialists (in the same flat `.agents/skills/` root):
- Cross-cutting: `kirion-database`, `kirion-api`, `kirion-concurrency`, `kirion-test-engineering`, `kirion-design-engineering`, `kirion-observability`, `kirion-performance`, `kirion-devsecops`.
- Stack-specific: `kirion-csharp`, `kirion-aspnet`, `kirion-efcore`, `kirion-php`, `kirion-laravel`, `kirion-eloquent`, `kirion-laravel-security`, `kirion-laravel-runtime`.

Create a temporary task skill with `kirion-skill-smith` only if the work has a narrow unusual multistep protocol, existing skills do not cover it, it demonstrably saves coordination, and authorized temporary storage exists. Don't create an extra approval layer for skill selection or confuse skill loading with task completion.
