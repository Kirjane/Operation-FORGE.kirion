# Project Second Brain

Project Second Brain is the embedded **read-path cognition harness, Git-only semantic routing layer, and Obsidian knowledge workbench** inside **Operation FORGE.kirion** (`v1.0.1`).

## Architecture & Control Plane (Git-Only + Obsidian-Only)

Second Brain runs **100% locally on Git and plain Markdown** with zero Notion or external SaaS dependencies:

```text
Git-tracked Markdown repository (source truth)
        ↓
Deterministic Node.js cognition harness (second-brain/tools/harness/)
  · Graduated PIO consequence floors (risk.js / route.js)
  · Obligation-locked 16-32 KB context compaction (context-compactor.js)
  · Threat & secret scanning (threat-scanner.js + security/secret-patterns.json)
  · Ephemeral read-only .forge/ BM25 recall with VERIFIED -> STALE Git decay (episodic-index.js)
  · Stateless handback formatting (handback.js -> cli.js handback)
  · Opt-in local Git provenance verifier (lib/fci/*)
        ↓
Zero-dep CLI (cli.js) & 7-tool stdio MCP server (mcp/server.mjs)
        ↓
Obsidian human workbench ([[cognitive-os/CENTRAL_BRAIN|CENTRAL BRAIN]])
```

### Quick Commands

```bash
node second-brain/tools/harness/cli.js doctor
node second-brain/tools/harness/cli.js intake --intent "Add payment reconciliation report"
node second-brain/tools/harness/cli.js bootstrap --task <task.json>
node second-brain/tools/harness/cli.js handback --title "..." --summary "..." --sha <40-char-sha>
node second-brain/tools/harness/cli.js recall --query "payment reconciliation" --repo <path>
python second-brain/tools/brain_health.py --check
```

For human navigation in Obsidian, start at **[[cognitive-os/CENTRAL_BRAIN|CENTRAL BRAIN]]**. The Obsidian graph is a human workbench and navigation aid — never an authority bypass.

## Prime Directive

> **Use the least process that makes uncertainty, authority, risk, and recovery sufficiently explicit for the decision at hand.**

## Authority Law

Technical Authority and exact Git/runtime observations govern repository mutations and acceptance (see root `AGENTS.md`, `SYSTEM_BOUNDARY.md`, and `EVIDENCE_CROSSWALK.md`). Second Brain classifies, routes, compiles bounded context, scans untrusted text, and checks evidence claims (`authority_granted: false`); it never grants Forge write/merge authority or overrides an authority denial.

See [[cognitive-os/05_AUTHORITY_AND_TRUTH]] and [[second-brain/03_AUTHORITY_ORDER]].

## Core Operating Loop

```text
OBSERVE → FRAME → RESEARCH → PLAN → DECIDE → EXECUTE → VERIFY → DEPLOY → OPERATE → OBSERVE OUTCOME → LEARN → UPDATE KNOWLEDGE
```

Rigor scales proportionally via [[cognitive-os/02_ADAPTIVE_RIGOR]] and root `protocols/project-inception.md`.

## Active Control Surfaces

- `cognitive-os/` — constitution, central brain, truth/certainty model, ontology, adaptive rigor.
- `planning/` — architecture, security, data, platform/operations, delivery, research, UX planning hubs.
- `decision-engine/` — decisions, reversibility, contradictions, what-if reasoning, reusable decision trees.
- `truth/` — claim/truth ledger model.
- `risk/` — risk and threat system.
- `scenario/` — failure and what-if scenarios.
- `assurance/` — verification, recovery proof, release gates.
- `incident/` — incidents, near misses, root-cause learning.
- `knowledge/` — patterns, anti-patterns, lessons and promotion rules.
- `mesh/` — atomic semantic concepts and deterministic routing lanes.
- `templates-v2/` & `templates/` — governed-object and handoff templates.
- `tools/harness/` — zero-dep Node CLI, 7-tool stdio MCP server, cognition/FCI/memory tests.
- `schemas/` & `harness/schema/` — machine-readable governed-object, task, evidence, and FCI provenance schemas.
- `second-brain/`, `chatgpt/`, `codex/`, `cursor/`, `checklists/`, `playbooks/`, `prompt-packs/`, `registries/`, `evals/`, `obsidian-presets/` — host guides, presets, and vault governance notes.

## Graph Philosophy

The `mesh/` layer holds atomic concepts connected by real semantic relationships. Projects, planning hubs, decisions, assurance, incidents, and operational knowledge link into that mesh — verified fail-closed by `python second-brain/tools/brain_health.py --check`.

See [[atlas/hubs/AI_TOOLCHAIN]], [[mesh/ai/Agent Authority Boundary]], and [[atlas/GRAPH_LENSES]].
