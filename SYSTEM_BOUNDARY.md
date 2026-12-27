---
id: SHARED-BOUNDARY-0001
type: doctrine
status: APPROVED
authority: doctrine
---
# System Boundary

KIRION Forge and Project Second Brain operate inside the unified `Operation-FORGE.kirion` monorepo. Without an explicit ownership boundary, an agent holding both has two answers to governance questions and no rule for choosing. This root file is the **single canonical source** of that boundary; duplicate mirrors inside `second-brain/` are prohibited and fail CI (`tools/entity_check.py`).

## One sentence

**Second Brain governs what should be true before and while work happens. Forge governs what may change and what counts as accepted.**

Second Brain is the read path: classification, risk consequence floors, lane/profile routing, omission-aware context compilation, ephemeral read-time staleness detection, and stage gates. Forge is the write path: bounded handoff, candidate branch, live `forge_guard.py` protection, writer report, mechanical diff/evidence checks, independent read-only review, acceptance, promotion, and durable-memory updates.

## Ownership

Each row has exactly one owner. The non-owner may reference the owner's decision; it may not make its own.

| Concern | Owner | Non-owner's position |
|---|---|---|
| Who may mutate a repository | **Forge** — `.forge/AUTHORITY.md` | The Brain never authorizes a mutation. Its gates authorize *progression to the next stage*, never permission to commit. |
| What is accepted, and by whom | **Forge** — `doctrine/authority-model.md` | A harness `PASS` is not acceptance. The Brain has no acceptance power. |
| Exact source state | **Forge** — read directly from Git | The Brain records the SHA it observed; it never asserts current authority from a note. |
| Whether work should start, and at what rigor | **Brain** — `protocols/project-inception.md` & `second-brain/tools/harness/lib/risk.js` | Forge inherits the applicability/risk class (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`). |
| Which knowledge and skills are in scope | **Brain** — `route.js`, `context.js`, `profiles/*.json`, `.agents/skills/catalog.json` | Context packs stay bounded (`<=32 KB` via obligation-locked compaction) and never pull `examples/empirical/` as active policy by default. |
| What must be proven before a stage | **Brain** — `second-brain/harness/config/gates.json` | Forge gates promotion, not stage progression; neither overrides the other. |
| Evidence vocabulary in a handoff or acceptance | **Forge** — `E0`–`E7` with type and provenance | Translate via [EVIDENCE_CROSSWALK.md](EVIDENCE_CROSSWALK.md). |
| Evidence vocabulary inside a harness run | **Brain** — harness capabilities | Same. |
| Standing of a durable claim over time | **Brain** — mechanical read-time Git staleness decay | Target-repo `.forge/` records store `anchored_sha` and `anchored_paths`; Brain downgrades `VERIFIED` to `STALE` at read time whenever anchored paths mutate after `anchored_sha`. |
| Target-repo operational memory (`.forge/{AUTHORITY,STATE,DECISIONS,LESSONS}.md`) | **Forge** — per-project isolated, Git-tracked, human-PR merged | Brain reads and indexes `.forge/` ephemerally per repo slug; it never auto-promotes or commits memory autonomously. |
| Cross-project engineering knowledge (`second-brain/{mesh,atlas,cognitive-os}/`) | **Brain** — reusable concepts, decision models, Obsidian workbench | Never overrides target-repo `.forge/` truth or observed Git/runtime state. |
| Incident authority during an incident | **Brain** — `second-brain/mesh/incident/Incident Command.md` | Forge's recovery recipes describe Git mechanics, not incident command. |

## The handoff between them

```text
BRAIN (Read Path)                                  FORGE (Write Path)
─────────────────                                  ──────────────────
task intake + PIO applicability
  ↓
classification + consequence floors
  ↓
profile/skill route + compacted context  ── CONTEXT ──►  bounded handoff
  (run_id, context_sha256, <=32KB)                         ↓
  ↓                                                      candidate branch (guarded by forge_guard.py)
stage gates (BOOTSTRAP → …)                                ↓
                                                         writer report + forge_cli check-diff / verify-evidence
                                                           ↓
  ◄──── EVIDENCE (translated per crosswalk) ───────────  independent read-only Nox review + acceptance
  ↓                                                        ↓
read-time Git staleness decay                            authorized promotion
ephemeral recall over .forge/                              ↓
                                                         human-PR .forge/*.md update
```

Two crossings, and both are typed:

**Brain → Forge carries context.** A Forge handoff originating from a harness run cites `run_id`, `context_sha256`, and the compiled document manifest. Forge inherits scope audibly instead of re-deriving it blindly.

**Forge → Brain carries evidence.** An acceptance record cites the exact 40-char candidate SHA and acceptance path, translated through [EVIDENCE_CROSSWALK.md](EVIDENCE_CROSSWALK.md). Brain never raises standing on receipt.

## Conflict rule

When sources disagree about a fact, resolve in this strict order:

1. **Observed runtime** — what the running system actually did.
2. **Exact Git state** — what the exact 40-char SHA contains.
3. **Forge authority records** — what was actually accepted in target-repo `.forge/`.
4. **Brain durable knowledge** — cross-project concepts and prior decisions.
5. **Either system's prose documentation** — what was written down.

A note is never authority over a SHA, and a SHA is never authority over an observation.

## Using one without the other

- **Forge alone** (e.g., on ChatGPT, Codex, or `LOW`-risk local fixes) is complete for governing change via `AGENTS.md`, flat `.agents/skills/`, `profiles/`, and `tools/forge_cli.py`.
- **Brain alone** is complete for conceptual research, Obsidian navigation, and risk/context planning, but a harness `PASS` never substitutes for Forge acceptance.

## Anti-goals

- Neither system collapses the other's distinct failure modes (cognition vs. mutation/acceptance).
- Neither system duplicates canonical root contracts inside `second-brain/`.
- This boundary introduces zero extra approval gates, zero Ed25519 PKI requirements, and zero Notion dependencies.
