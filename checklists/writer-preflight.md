# Writer Preflight

- [ ] Active authority role is `Code Writer` (or explicit `Integration Writer` via Maintainer handoff).
- [ ] Repository (`owner/repo`) and remote match the handoff.
- [ ] Source branch/ref and exact 40-char starting SHA verified via `python tools/forge_cli.py authority` (or `git rev-parse HEAD`).
- [ ] Target branch ownership, allowed paths, and forbidden surfaces are explicit (for Bounded Test Writers: strictly `tests/**` / `*.Tests/**`).
- [ ] Dependencies and active collisions are checked (`parallel/active-work.md`).
- [ ] Relevant `AGENTS.md`, `.forge/{STATE,DECISIONS,LESSONS}.md`, and applicable skills from `.agents/skills/` are loaded.
- [ ] Canonical [semantic naming rule](../AGENTS.md#semantic-naming-and-readability) loaded; domain vocabulary and callsites inspected.
- [ ] Live safety hook verified (`integrations/antigravity/plugins/kirion-forge/hooks/forge_guard.py` on Antigravity/Claude Code, treated as defense-in-depth alongside CI `forge_cli.py` and GitHub branch protection).
- [ ] Risk class (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) and applicable mechanical gates selected ([ui-journey-oracle.md](ui-journey-oracle.md), [anti-stale-test-review.md](anti-stale-test-review.md), [persistent-deployment.md](persistent-deployment.md)).
- [ ] Before CLOSE: run `tools/forge_cli.py check-diff` and `tools/forge_cli.py verify-evidence`, never self-approve, never push directly to `main`, never weaken assertions to get green CI.
