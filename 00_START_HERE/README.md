# 00 — START HERE

This folder is the human-facing front door to **Operation FORGE.kirion (`v1.0.0-supervised`)** across **Antigravity, ChatGPT, Codex, and Claude Code**.

## 1. Choose Your Host Entry

- **Universal / Antigravity / Any Git-capable Agent:** Start with [../BOOTSTRAP.md](../BOOTSTRAP.md) and load the single intake router [../protocols/project-inception.md](../protocols/project-inception.md).
- **Antigravity Native Plugin:** Uses `integrations/antigravity/plugins/kirion-forge/` (5 personas + hardened `PreToolUse` `forge_guard.py`) and the single flat skill directory `.agents/skills/` (configure `~/.gemini/config/skills.json` with one entry pointing to `.agents/skills`).
- **ChatGPT (GitHub Connector):** Start with [../BOOTSTRAP_CHATGPT.md](../BOOTSTRAP_CHATGPT.md) or paste [COPY_PASTE_THIS_FIRST.md](COPY_PASTE_THIS_FIRST.md).
- **Codex / Claude Code:** Start with [../BOOTSTRAP_CODEX.md](../BOOTSTRAP_CODEX.md) (Claude Code also consumes `hooks/forge_guard.py` directly via `PreToolUse`).
- **Human Knowledge Workbench (Obsidian):** Open `second-brain/` directly in Obsidian (`00_SECOND_BRAIN_ATLAS.md` / `CENTRAL_BRAIN.md`). Zero copied skills; validated via `python second-brain/tools/brain_health.py --check`.

## 2. Copy-Paste Launchers

| Scenario | Launcher |
| :--- | :--- |
| Starting a project, triaging risk, auditing an existing repo, or acting as `Maintainer` | [COPY_PASTE_THIS_FIRST.md](COPY_PASTE_THIS_FIRST.md) |
| Executing a bounded `Code Writer` handoff (`Jane` / `Iris` / Bounded Test Writer) | [CODE_WRITER_BOOTSTRAP_HANDOFF.md](CODE_WRITER_BOOTSTRAP_HANDOFF.md) |
| Combining multiple accepted branches as `Integration Writer` (`Lucien`) | [INTEGRATION_WRITER_BOOTSTRAP_HANDOFF.md](INTEGRATION_WRITER_BOOTSTRAP_HANDOFF.md) |

## 3. Progressive Loading Order (Do Not Ingest the Whole Repo)

1. [../AGENTS.md](../AGENTS.md) and your host bootstrap (`BOOTSTRAP*.md`).
2. [../protocols/project-inception.md](../protocols/project-inception.md) (`Origin × Work Mode × Risk`).
3. Active formal role in [../roles/](../roles/) + persona overlay in [../profiles/personas/](../profiles/personas/).
4. Target project's exact Git state (`git rev-parse HEAD`) and `.forge/{AUTHORITY,STATE,DECISIONS,LESSONS}.md`.
5. Risk-proportional skills from [../.agents/skills/](../.agents/skills/) per [../BOOTSTRAP.md](../BOOTSTRAP.md) (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json` + [../standards/frontend/](../standards/frontend/) if UI is touched).
6. Second Brain Node CLI/MCP (`second-brain/tools/harness/`) for `HIGH`/`CRITICAL` intake, 16–32 KB compaction, or ephemeral `.forge/` recall.
