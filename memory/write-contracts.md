# Canonical Repository Write-Path Contracts

This specification reconciles proposed institutional memory write destinations against the actual KIRION Forge repository hierarchy and defines fail-closed write rules for every durable and disposable artifact class.

Related canonical documents:
- [memory/README.md](README.md)
- [memory/lifecycle.md](lifecycle.md)
- [memory/reconciliation.md](reconciliation.md)
- [memory/supersession.md](supersession.md)
- [memory/compaction.md](compaction.md)
- [.forge/EXPERIENTIAL_INTELLIGENCE_ARCHITECTURE.md](../.forge/EXPERIENTIAL_INTELLIGENCE_ARCHITECTURE.md)

---

## 1. Exact Write-Path Matrix

| Data Class | Canonical Repository Path | Authority Required | Format & Naming | Direct Agent Self-Write? |
|---|---|---|---|---|
| **Project decisions, failures, lessons, supersession, next action** | `<target-repo>/memory/records/<record-id>.json` + `<target-repo>/memory/INDEX.json` | Independent non-author review + Technical Authority grant on non-protected branch | Deterministic JSON (`mem-<sha256[:16]>.json`), sorted keys, provenance & exact `candidate_sha` | **NO** — staging candidate only until authorized promotion |
| **Forge-wide institutional engineering lessons** | `memory/institutional/<record-id>.json` + `second-brain/knowledge/` (governed Markdown via PR) | Independent non-author review + Technical Authority grant | Deterministic JSON records + linked Markdown in `second-brain/knowledge/` | **NO** — review-only proposal first |
| **Skill improvements & discriminating tests** | `arsenal/manifest.json` + `.agents/skills/<slug>/SKILL.md` or `integrations/antigravity/plugins/kirion-forge/skills/<slug>/SKILL.md` + `arsenal/tests/` | Isolated branch, pinned `blob_sha`/`sha256`, delta security scan pass, independent review | SKILL.md with verified YAML frontmatter + manifest pin update | **NO** — emitted as review-only diff proposal in staging/proposals |
| **Learning engine, compiler & Factory code** | `second-brain/tools/harness/lib/`, `second-brain/tools/harness/mcp/`, `integrations/antigravity/factory/` | Ordinary governed source PR + independent non-author review | Semantic domain module names (per `AGENTS.md`) | **NO** — never mutated by automated learning |
| **Mission state, leases & execution evidence** | Local `ContractJournal` SQLite WAL + `.forge/evidence/` + GitHub Issues/PRs | Explicit MissionPacket v2 + verified actor/host binding | Hash-chained SQLite events + SHA-256 evidence manifests | **Scoped receipts only** — never overwrites historical events |
| **Pending handback & lesson staging candidates** | `${PSB_HARNESS_STATE_DIR}/handback-candidates/*.json`, `${PSB_HARNESS_STATE_DIR}/lesson-proposals/*.json`, `${PSB_HARNESS_STATE_DIR}/skill-proposals/*.json` | Validated schema + allowlisted repo + threat/secret check | Atomic no-overwrite JSON (`flag: 'wx'`, mode `0600`) | **YES (non-authoritative staging only)** |
| **Rebuildable episodic search index** | `${PSB_HARNESS_STATE_DIR}/episodic-index/<repo-slug>.sqlite` (or `.json` fallback) | Rebuilt strictly from approved Git `memory/records/` & authorized redacted episodes | Disposable SQLite FTS5 DB (never committed to Git by default) | **YES (reconstructible cache only)** |
| **Optional operator preferences (P2)** | `${PSB_HARNESS_STATE_DIR}/operator-preferences/<repo-slug>.json` | Explicit operator opt-in; never grants authority | Scoped non-authoritative JSON | **YES (non-authoritative hint only)** |

---

## 2. Target Repositories Without an Existing `memory/` Directory

If an allowlisted target project repository does not yet contain a `memory/` directory:

1. **Do not silently invent or commit a parallel memory policy.**
2. Handback capture and experience distillation continue writing **non-authoritative review candidates** to `${PSB_HARNESS_STATE_DIR}`.
3. Promotion returns a structured `MEMORY_ROOT_UNINITIALIZED` block together with a **proposed bootstrap contract** (`memory/README.md`, `memory/INDEX.json`, `memory/records/.gitkeep`) that requires explicit Maintainer / Technical Authority authorization before initialization.

---

## 3. Atomic, Idempotent, and Fail-Closed Write Invariants

Every write into canonical repository memory (`memory/records/` or `memory/institutional/`) must enforce all of the following checks before touching disk:

1. **Repository scope allowlist:** Exact case-insensitive match against `PSB_MEMORY_ALLOWED_REPOSITORIES` and canonical `realpath` containment inside `PSB_HARNESS_ALLOWED_REPO_ROOTS`. Reject symlinks, junctions, `..` traversal, and `.git` segments.
2. **Protected branch denial:** Read current Git `HEAD` branch (`git rev-parse --abbrev-ref HEAD`). Refuse promotion on `main`, `master`, `production`, `release/*`, or detached `HEAD` unless an explicit isolated non-protected branch is active.
3. **Exact base SHA pinning (stale-state refusal):** Promotion requires `expected_base_sha` matching the observed 40-char `HEAD` commit of the target repository. If `HEAD` drifted since review, fail closed with `STALE_BASE_SHA`.
4. **Non-author separation:** Promotion requires an explicit `authority_grant` containing `reviewer_id`, `author_id`, `grant_ref`, and `decision: "APPROVED"`. Fail closed if `reviewer_id === author_id` (`SELF_APPROVAL_DENIED`) or if `grant_ref` is missing/revoked.
5. **Constitutional & boundary protection:** Reject any memory or skill promotion targeting `AGENTS.md`, `SYSTEM_BOUNDARY.md`, `EVIDENCE_CROSSWALK.md`, `SHARED_DOCS.sha256`, `doctrine/`, `security/`, or authority/assurance kernel files.
6. **Threat, injection & credential gates:** Re-run invisible-Unicode, prompt-injection, and two-pass credential scans on the final canonical payload before writing.
7. **Supersession & contradiction integrity:** If an active canonical record exists for the same `subject_key` with conflicting content and no explicit `supersedes_id` pointing to it, fail closed with `CONTRADICTORY_ACTIVE_RECORD`. When `supersedes_id` is supplied and matches the prior active record, atomically transition the prior record to `status: "SUPERSEDED"` with `superseded_by: <new-id>` (never deleting history).
8. **Atomic persistence & deterministic index update:** Write to a unique temporary file in the same directory with `wx` exclusivity, `fsync` / rename atomically into place, and deterministically update `memory/INDEX.json` with SHA-256 content digests so clean clones verify integrity offline.
9. **No raw transcript or local DB commits:** Raw chat logs, unredacted tool dumps, credentials, and `.sqlite` index files are prohibited from canonical Git memory directories.
