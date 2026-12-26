# Maintainer Preflight & Closeout

## Preflight
- [ ] Active authority role is `Maintainer` (transition to `Acceptance Agent` is explicit and never self-accepts authored code).
- [ ] Repository/remote identity, authority branch, and exact 40-char `HEAD` SHA are directly observed.
- [ ] Intake routed through the single [Project Inception & Intake Protocol](../protocols/project-inception.md) (`Origin × Work Mode × Risk`).
- [ ] Existing `.forge/{AUTHORITY,STATE,DECISIONS,LESSONS}.md` and active collisions loaded; runtime state distinguished from Git state.
- [ ] For `HIGH`/`CRITICAL` work: Second Brain `intake` + `bootstrap` executed (`<=32 KB` compacted context) and PIO discovery / ADR closed before mutating code.
- [ ] Applicable profile (`profiles/*.json`) and 1–3 skills from `.agents/skills/` assigned; if multi-branch merge is needed, explicit `Integration Writer` handoff issued to `Lucien` (never self-integrating own edits).
- [ ] For `HIGH`/`CRITICAL` independent test proof: separate fresh-context Bounded Test Writer leased mechanically to `tests/**` only via `forge_cli.py check-diff`, preserving strictly read-only `Nox` review at frozen exact SHA.
- [ ] Destructive actions, if any, have separate explicit Technical Authority authorization; stop conditions are explicit.

## Closeout (`MEDIUM` / `HIGH` / `CRITICAL` — Mandatory)
- [ ] Independent read-only `Nox` review recorded at the exact frozen candidate SHA.
- [ ] Mechanical evidence receipt verified (`tools/forge_cli.py verify-evidence` + `E0`–`E7` crosswalk).
- [ ] **Mandatory Learning Closeout (Absorbed Scribe Discipline):** Explicitly record either a proposed `.forge/LESSONS.md` entry (with `anchored_sha` and `anchored_paths`, human-PR reviewed) **or** an explicit `NO_LESSON_EXTRACTED` note in the closeout receipt so operational lessons never silently evaporate.
