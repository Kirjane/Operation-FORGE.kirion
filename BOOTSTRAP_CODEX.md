# KIRION Forge — Codex & Claude Code Bootstrap

Thin host adapter for **OpenAI Codex** and **Claude Code** working in a local Git checkout. All canonical rules live in [AGENTS.md](AGENTS.md), [BOOTSTRAP.md](BOOTSTRAP.md), and [protocols/project-inception.md](protocols/project-inception.md).

## Discovery & Guardrail Setup

1. **Flat Skills Auto-Discovery:** All 32 canonical Agent Skills live flat at `.agents/skills/<slug>/SKILL.md` (with `.agents/skills/catalog.json`). Point Codex / Claude Code skill discovery directly to `.agents/skills/` — zero symlinks, zero copies.
2. **Claude Code `PreToolUse` Guardrail Status (Honest Capability Boundary):**
   - Script: `integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py`
   - Evaluates both Antigravity (`toolCall`) and Claude Code (`tool_name`, `tool_input.command`, `tool_input.file_path`) input schemas in Python (`evaluate_pre_tool_use`), **however** its CLI `main()` currently emits Antigravity's `{"decision": "deny"|"allow"}` output JSON with exit `0` rather than Claude Code's `hookSpecificOutput.permissionDecision` / exit `2` wire response.
   - Do **not** rely on `forge_guard.py` as a live Claude Code `PreToolUse` blocking hook until a human-authorized guardrail update adds Claude Code `hookSpecificOutput` output formatting; until then, enforce diff hygiene and PR-body evidence receipts via CI `tools/forge_cli.py` and GitHub branch protection.
3. **Optional Second Brain Node CLI / MCP (`HIGH` / `CRITICAL` tasks):**
   - CLI (zero external dependencies): `node second-brain/tools/harness/cli.js doctor|intake|bootstrap|evaluate|scan|compact|recall`
   - Stdio MCP server (requires `npm ci --ignore-scripts` in `second-brain/tools/harness/mcp`): `node second-brain/tools/harness/mcp/server.mjs --stdio`

## Daily Workflow

1. Run `python tools/forge_cli.py authority` to observe exact repo, branch, and 40-char `HEAD` SHA.
2. Triage via [protocols/project-inception.md](protocols/project-inception.md) (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).
3. Load skills proportionally to risk from `.agents/skills/` per [BOOTSTRAP.md](BOOTSTRAP.md) (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json` + `standards/frontend/` if UI is touched).
4. Before PR/review: run `python tools/forge_cli.py check-diff --base <base-sha> --head HEAD --risk HIGH --allow <owned-prefixes...>` and embed the fenced ```` ```json forge-evidence-receipt ```` block from [BOOTSTRAP.md](BOOTSTRAP.md) directly in the PR description (verified in CI by `python tools/forge_cli.py verify-pr-receipt` against exact `pull_request.head.sha` and `pull_request.base.sha`).
5. Never self-approve or merge; submit frozen exact-SHA candidate for fresh-context read-only `Nox` review and Engineer acceptance.
