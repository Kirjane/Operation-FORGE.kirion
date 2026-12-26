# Operation FORGE.kirion — Architecture

## Control Plane vs. Cognition Plane (Zero Duplication)

- **Forge Control Plane (Python stdlib + Markdown):** Owns authority, 5 formal roles (`roles/`), live dual-host `PreToolUse` safety (`integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py`), Git/diff/evidence/plugin CLI (`tools/forge_cli.py`), repo/hygiene checks (`tools/forge_check.py`, `tools/entity_check.py`), and target-repo `.forge/*.md` operational memory.
- **Second Brain Cognition Plane (Node.js + Single Obsidian Vault):** Owns task intake, graduated PIO consequence floors (`risk.js`/`route.js`), 16–32 KB obligation-locked compaction (`context-compactor.js`), prompt-injection/secret scanning (`threat-scanner.js`), strictly ephemeral read-only BM25 recall with Git `VERIFIED → STALE` staleness decay (`episodic-index.js`), 7-tool Git-only MCP + CLI parity, and the single deduplicated Obsidian workbench (`second-brain/`).
- **Shared Security Contract:** `security/secret-patterns.json` is the single secret/credential regex source consumed by both Python (`tools/forge_cli.py`) and Node.js (`second-brain/tools/harness/lib/threat-scanner.js`).
- **Host-Agnostic Craft Layer:** Flat `.agents/skills/<slug>/SKILL.md` (32 slugs + `catalog.json`), `standards/frontend/` (422-line E1–E2 standard), and root `profiles/` work identically across Antigravity, ChatGPT, Codex, and Claude Code with zero symlinks and zero duplicated plugin skill trees.
- **Empirical Learning Firewall:** `examples/empirical/` stores real commercial product studies (Salryn, Talibon, playbooks) explicitly marked `NON_AUTHORITATIVE_REFERENCE` and excluded by default from Second Brain context and recall unless `include_empirical: true` is passed.
