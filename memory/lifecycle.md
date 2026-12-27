# Memory Lifecycle & Mechanical Git Staleness Decay

Operation FORGE uses a **Two-Tier Memory Architecture** (see [SYSTEM_BOUNDARY.md](../SYSTEM_BOUNDARY.md)):

1. **Tier 1 — Target-Repo Durable Operational Memory (Git-Tracked, Forge-Owned):**
   - Each governed repository maintains plain, human-readable Markdown inside `.forge/`:
     - `.forge/AUTHORITY.md` — canonical repo identity, branch policy, technical authority.
     - `.forge/STATE.md` (or `SSOT_CURRENT.md`) — current architectural & operational state.
     - `.forge/DECISIONS.md` — closed ADRs and product/engineering rules.
     - `.forge/LESSONS.md` — verified incident & postmortem lessons (promoted via human-reviewed Git PR only; zero autonomous promotion).
   - **No Ed25519 PKI or SQLite WAL required:** Protected Git branches + human PR review are the trust anchor.

2. **Tier 2 — Ephemeral Read-Time Recall & Staleness Decay (Brain-Owned, Zero Shadow State):**
   - Every durable claim or lesson record in `.forge/*.md` (or optional `.forge/records/*.json`) includes structured YAML frontmatter anchoring it to exact Git truth:

```yaml
---
id: LESSON-2026-001
standing: VERIFIED        # VERIFIED | SUPPORTED | HYPOTHESIS | SUPERSEDED
anchored_sha: "<40-char-git-sha>"
anchored_paths:
  - src/billing/
  - migrations/
updated_at: "2026-12-26"
---
```

   - **Mechanical `VERIFIED → STALE` Decay (`EVIDENCE_CROSSWALK.md` Rule 5):** When `second-brain/tools/harness/lib/episodic-index.js` (`memory_recall` / `cli.js recall`) rebuilds its strictly ephemeral, read-only BM25 index from the target repo's `.forge/`, it runs read-only `git merge-base --is-ancestor <anchored_sha> HEAD` and `git diff --name-only <anchored_sha>..HEAD -- <anchored_paths>`.
   - If `anchored_sha` is not an ancestor of `HEAD` **or** any path in `anchored_paths` mutated after `anchored_sha`, the record is **mechanically downgraded at read time to `standing: "STALE"`** (demoted in ranking and stamped `STALE(since <sha8>)` in compacted context).
   - **Zero Shadow Persistence:** The ephemeral BM25 index is never committed to Git and accepts zero `ingestEpisode` writes. Git `.forge/` remains the sole durable source of truth.
   - **Per-Project Isolation:** Recall reads exclusively from the active target repository's `.forge/` and hard-excludes `examples/empirical/` unless `include_empirical: true` is explicitly passed.

## Lifecycle Transitions

1. **Captured (Staging):** End-of-mission `Maintainer` closeout emits either a threat-scanned `.forge/LESSONS.md` PR candidate or explicit `NO_LESSON_EXTRACTED`.
2. **Accepted (Durable):** Engineer merges the PR into the target repository's `.forge/` with exact `anchored_sha` and `anchored_paths`.
3. **Decayed (`STALE`):** Automatically flagged at read time when anchored source files change; never silently treated as current `VERIFIED` truth.
4. **Superseded / Archived:** Marked `standing: SUPERSEDED` with `superseded_by: <id>` when a newer accepted decision replaces it.
