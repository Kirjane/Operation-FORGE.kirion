# KIRION Forge — Codex & Claude Code Bootstrap

Thin host adapter for **OpenAI Codex** and **Claude Code** working in a local Git checkout. All canonical rules live in [AGENTS.md](AGENTS.md), [BOOTSTRAP.md](BOOTSTRAP.md), and [protocols/project-inception.md](protocols/project-inception.md).

## Discovery & Guardrail Setup

1. **Flat Skills Auto-Discovery:** All 32 canonical Agent Skills live flat at `.agents/skills/<slug>/SKILL.md` (with `.agents/skills/catalog.json`). Point Codex / Claude Code skill discovery directly to `.agents/skills/` — zero symlinks, zero copies.
2. **Claude Code `PreToolUse` Guardrail (Shared Script):** Claude Code can invoke the exact same zero-dependency script as Antigravity (ready-to-copy template at [templates/claude-code-settings.json](templates/claude-code-settings.json)):
   - Script: `integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py`
   - Supports Claude Code `PreToolUse` JSON (`tool_name`, `tool_input.command`, `tool_input.file_path`) natively alongside Antigravity payloads.
   - Blocks force pushes, direct/bare pushes to protected branches, destructive `git reset --hard` / `git clean -f` / `.git` deletion, `gh pr merge` / self-approval, `dotnet ef database drop`, SQL `DROP`/`TRUNCATE`, `php artisan migrate:fresh --force`, and writes to `~/.gemini/config`, `.git/`, or the pinned Forge repo.
   - Treat `forge_guard.py` as defense-in-depth paired with CI `tools/forge_cli.py` and GitHub branch protection.
3. **Optional Second Brain Node CLI / MCP (`HIGH` / `CRITICAL` tasks):**
   - CLI (zero external dependencies): `node second-brain/tools/harness/cli.js doctor|intake|bootstrap|evaluate|scan|compact|recall`
   - Stdio MCP server (requires `npm ci --ignore-scripts` in `second-brain/tools/harness/mcp`): `node second-brain/tools/harness/mcp/server.mjs --stdio`

## Daily Workflow

1. Run `python tools/forge_cli.py authority` to observe exact repo, branch, and 40-char `HEAD` SHA.
2. Triage via [protocols/project-inception.md](protocols/project-inception.md) (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).
3. Load skills proportionally to risk from `.agents/skills/` per [BOOTSTRAP.md](BOOTSTRAP.md) (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json` + `standards/frontend/` if UI is touched).
4. Before PR/review: run `python tools/forge_cli.py check-diff --base <base-sha> --allow <owned-prefixes...>` and emit the shared PR Evidence Receipt from [BOOTSTRAP.md](BOOTSTRAP.md) validated via `python tools/forge_cli.py verify-evidence`.
5. Never self-approve or merge; submit frozen exact-SHA candidate for fresh-context read-only `Nox` review and Engineer acceptance.
