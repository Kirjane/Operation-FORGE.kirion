# KIRION Forge Antigravity Plugin Rules

This file is a thin native plugin pointer to the single canonical root constitution in `AGENTS.md`, `SYSTEM_BOUNDARY.md`, and `EVIDENCE_CROSSWALK.md`.

## 1. Core Invariants
- Observable runtime and exact 40-character Git SHAs outrank memory and prose.
- Route every task through `protocols/project-inception.md` (`Origin × Work Mode × Risk`).
- Separate the 5 formal authority roles (`roles/`) from the 5 Kirion delivery personas (`Maintainer`, `Lucien`, `Jane`, `Iris`, `Nox`).
- Load skills proportionally to risk from flat `.agents/skills/<slug>/SKILL.md` (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json` per `BOOTSTRAP.md`; single `~/.gemini/config/skills.json` entry, zero nested duplicate plugin skills).
- Never load `examples/empirical/` as active policy for unrelated repositories.
- Configure `git config core.autocrlf false` on Windows worktrees.

## 2. Defense-in-Depth Safety Boundary
- `hooks/forge_guard.py` (`PreToolUse`) is defense-in-depth paired with `tools/forge_cli.py` (`check-diff`, `verify-evidence`), CI, and GitHub branch protection — never a solo sandbox.
- Prohibited without separate explicit Technical Authority authorization: `git push --force`, direct or bare pushes to `main`/`master`/`production`/`release`, `git reset --hard`, `git clean -f`, `gh pr merge`, self-approval (`gh pr review --approve`), destructive DB resets (`dotnet ef database drop`, SQL `DROP`/`TRUNCATE`, `php artisan migrate:fresh --force`), and writes to `~/.gemini/config/`, `.git/`, or the read-only global Forge pin.

## 3. Review & Acceptance Independence
- `Antigravity-Nox` is strictly read-only at a frozen exact 40-char SHA; any new commit invalidates prior review evidence.
- For `HIGH`/`CRITICAL` independent test proof, dispatch a separate fresh-context Bounded Test Writer leased mechanically to `tests/**` only via `tools/forge_cli.py check-diff`.
