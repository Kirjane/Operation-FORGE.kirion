# Maintainer Preflight & Closeout

## Preflight
- [ ] Active authority role is `Maintainer` (transition to `Acceptance Agent` is explicit and never self-accepts authored code).
- [ ] Repository/remote identity, authority branch, and exact 40-char `HEAD` SHA are directly observed.
- [ ] Intake routed through the single [Project Inception & Intake Protocol](../protocols/project-inception.md) (`Origin × Work Mode × Risk`).
- [ ] Existing `.forge/{AUTHORITY,STATE,DECISIONS,LESSONS}.md` and active collisions loaded; runtime state distinguished from Git state.
- [ ] For `HIGH`/`CRITICAL` work: Second Brain `intake` + `bootstrap` executed (`<=32 KB` compacted context) and PIO discovery / ADR closed before mutating code.
- [ ] Applicable profile (`profiles/*.json`) and risk-proportional skills from `.agents/skills/` assigned (`LOW`: 1–2, `MEDIUM`: 2–4, `HIGH`/`CRITICAL`: all `required_skills` from matched `profiles/*.json`); if multi-branch merge is needed, explicit `Integration Writer` handoff issued to `Lucien` (never self-integrating own edits).
- [ ] For `HIGH`/`CRITICAL` independent test proof: separate fresh-context Bounded Test Writer leased mechanically to `tests/**` only via `forge_cli.py check-diff`, preserving strictly read-only `Nox` review at frozen exact SHA.
- [ ] Destructive actions, if any, have separate explicit Technical Authority authorization; stop conditions are explicit.

## Seven-Question Maintainer Anti-Drift Gate (Empirical Lesson: `#18`)
Before dispatching writers or consolidating multi-slice work, verify all 7 questions from directly observed state:
1. **Live Capability:** Are every named actor, tool, hook, and runtime dependency actually available in this session (never dispatch to an unavailable actor or repo)?
2. **Exact Target:** Does the active branch/entrypoint match the real user-facing product target (never accept a legacy shell or unmounted route)?
3. **Active vs. Draft Governance:** Are we enforcing only active, pinned governance (never confusing draft proposals or `examples/empirical/` with live policy)?
4. **Independent Review Before Consolidation:** Has every slice cleared independent review before consolidating large multi-file deliverables?
5. **Bounded Decision Surface:** Are we resolving only active-slice blockers without expanding scope into parked future work?
6. **Evidence Honesty:** Are all `SOURCE`, `TESTED`, `RUNTIME_OBSERVED`, and `NOT_RUN` claims separated strictly per `EVIDENCE_CROSSWALK.md`?
7. **Observed Reality:** Has every material claim been checked against live Git/runtime rather than chat memory?

## Closeout (`MEDIUM` / `HIGH` / `CRITICAL` — Mandatory)
- [ ] Independent read-only `Nox` review recorded at the exact frozen candidate SHA.
- [ ] Mechanical evidence receipt verified (`tools/forge_cli.py verify-evidence` + `E0`–`E7` crosswalk).
- [ ] **Mandatory Learning Closeout (Absorbed Scribe Discipline):** Explicitly record either a proposed `.forge/LESSONS.md` entry (with `anchored_sha` and `anchored_paths`, human-PR reviewed) **or** an explicit `NO_LESSON_EXTRACTED` note in the closeout receipt so operational lessons never silently evaporate.
