# Operation FORGE.kirion (`v1.0.0-supervised`)

**Operation FORGE.kirion** is a unified, host-agnostic engineering operating system combining **KIRION Forge** (write-path governance, flat 32-skill Arsenal, Frontend Engineering Standard, mechanical diff/evidence gates, and dual-host `forge_guard.py`) with **Project Second Brain** (read-path Git-only cognition harness, 7-tool MCP server, ephemeral read-time Git staleness recall, and single Obsidian knowledge workbench).

> **Quick Start:** Open [00_START_HERE/README.md](00_START_HERE/README.md) for copy-paste launchers across **Antigravity, ChatGPT, Codex, and Claude Code**.

---

## How Everything Fits Together (5-Layer Unified Architecture)

| Layer | Canonical Owner | What It Does |
| :--- | :--- | :--- |
| **L0 — Constitution** | [AGENTS.md](AGENTS.md), [SYSTEM_BOUNDARY.md](SYSTEM_BOUNDARY.md), [EVIDENCE_CROSSWALK.md](EVIDENCE_CROSSWALK.md), [roles/](roles/) | Single-source laws, 5 formal authority roles (`Maintainer`, `Code Writer`, `Integration Writer`, `Reviewer`, `Acceptance Agent`), and `E0`–`E7` honesty discipline. |
| **L1 — Intake & Cognition** | [protocols/project-inception.md](protocols/project-inception.md) + `second-brain/tools/harness/` (Node.js, Git-only) | Single intake router (`Origin × Work Mode × Risk`), graduated PIO consequence floors, 16–32 KB obligation-locked compaction, prompt-injection/secret scanning, and 7-tool MCP + CLI parity. |
| **L2 — Craft & Overlays** | [.agents/skills/](.agents/skills/) (32 flat slugs + `catalog.json`), [standards/frontend/](standards/frontend/), [profiles/](profiles/) | Host-agnostic skills, Lucien Frontend E1–E2 standard, stack profiles, 5 Kirion delivery persona overlays (`Maintainer`, `Lucien`, `Jane`, `Iris`, `Nox`), and firewalled [examples/empirical/](examples/empirical/). |
| **L3 — Guarded Execution** | [BOOTSTRAP.md](BOOTSTRAP.md), [BOOTSTRAP_CHATGPT.md](BOOTSTRAP_CHATGPT.md), [BOOTSTRAP_CODEX.md](BOOTSTRAP_CODEX.md), `integrations/antigravity/plugins/kirion-forge/`, `tools/forge_cli.py` | Dual-host `PreToolUse` `forge_guard.py` (Antigravity + Claude Code), stdlib Git/diff/evidence/plugin CLI, shared [security/secret-patterns.json](security/secret-patterns.json). |
| **L4 — Verification & Memory** | [checklists/](checklists/), [evals/](evals/), per-project `.forge/*.md`, and [second-brain/](second-brain/) Obsidian vault | Mechanical P0 gates (UI desktop+mobile screenshots, anti-stale-test diffs, persistent-DB upgrade proof), strictly read-only frozen-SHA `Nox` review, plain Git `.forge/*.md` memory with read-time `VERIFIED → STALE` decay. |

---

## Risk-Proportional Daily Golden Path

- **`LOW`** *(small reversible fix, zero consequence floors)*: `AGENTS.md` + live `forge_guard.py` + exact 40-char SHA + real test output. Zero extra ceremony.
- **`MEDIUM`** *(bounded feature / UI slice)*: 5-line PIO scope & oracle block + 2–4 applicable skills from `.agents/skills/` (+ `standards/frontend/` if UI) + `tools/forge_cli.py check-diff` & `verify-evidence` + fresh-context `Nox` review + `Maintainer` lesson-or-`NO_LESSON_EXTRACTED` closeout.
- **`HIGH` / `CRITICAL`** *(money, auth, migrations, persistent deploys, multi-surface)*: Second Brain `intake` + `bootstrap` (`<=32 KB`, MCP or `node second-brain/tools/harness/cli.js`) + all `required_skills` from matched `profiles/*.json` + `Lucien` PIO Socratic discovery / ADR + Bounded Test Writer (`tests/**` lease via `forge_cli.py check-diff`) + UI/Persistent-Deploy/Anti-Stale-Test proof + read-only `Nox` review + Engineer merge + `.forge/*.md` update.

---

## Validation

```bash
# Full core entity check (Forge structure, schemas, links, flat 32 skills, hygiene, plugin, forge_guard bypasses, Node harness & MCP)
python tools/entity_check.py --ci

# Single Obsidian vault graph health
python second-brain/tools/brain_health.py --check
```

Legacy convergence-era experimental/fixture code from `86238cd6eb86aafa9477535014fab3e46a5573c7` is preserved read-only on Git tag `archive/convergence-2026-12`.
