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

## 3. Atomic, Idempotent, and Fail-Closed Write Invariants (V3)

Every write into canonical repository memory (`memory/records/` or `memory/institutional/`) must enforce all of the following checks before mutating Git refs or disk:

1. **Complete worktree & Git metadata custody:** Verify `repository` against the protected `root-trust-anchor.json` (`0600` on POSIX) + Root-signed `trust-bundle.json` and match exact non-symlink `(st_dev, st_ino)` custody across `repo_root`, `.git`, `.git/config` (rejecting dangerous `fsmonitor`/`hooksPath`/`sshCommand` directives), `.git/refs`, `.git/objects`, and `.git/HEAD` (never trusting mutable `remote.origin.url` or case-folding POSIX paths).
2. **Protected branch denial:** Read current Git `HEAD` branch using hardened Git flags (`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.ext.allow=never`). Refuse promotion on `main`, `master`, `production`, `release/*`, or detached `HEAD`.
3. **Exact base SHA pinning & canonical subdir cleanliness:** Promotion requires `expected_base_sha` matching observed `HEAD` and cleanliness of the target canonical memory subdir (`memory/` or `memory/institutional/`), while leaving unrelated engineering work elsewhere in the worktree untouched.
4. **Anchored Ed25519 dual-signature separation & crash-safe replay ledger:** Promotion and recovery both require independent `AuthorityIssuer` + independent non-author `Reviewer` Ed25519 signatures (distinct key IDs, public keys, and actors) over RFC 8785 JCS domain-separated payloads, verified via maintained crypto libraries (`node:crypto` / Python `cryptography`) with strict small-order/non-canonical rejection, freshness checkpoints, and cross-process dead-PID-recoverable replay & monotonic epoch ledgers.
5. **Constitutional & boundary protection:** Reject any memory or skill promotion targeting `AGENTS.md`, `SYSTEM_BOUNDARY.md`, `EVIDENCE_CROSSWALK.md`, `SHARED_DOCS.sha256`, `doctrine/`, `security/`, or authority/assurance kernel files.
6. **Threat, injection & credential gates:** Re-run invisible-Unicode, prompt-injection, and two-pass credential scans on the final canonical payload before writing.
7. **Append-only lineage, terminal checkpoints & historical revocations:** Historical canonical records (`schema_version: 3`) are immutable and never modified or re-signed. Every read verifies 1-to-1 `git ls-tree` membership, unbroken genesis chain, Root-signed terminal `lineage_checkpoints` (detecting coordinated record+index omission), and explicit `revoked_records` status.
8. **Single atomic Git-tree CAS commit & path-scoped sync:** Stage canonical blobs into a private `GIT_INDEX_FILE` (`forge-memory-tmp-index-<txId>`), advance both `refs/heads/<branch>` and `refs/forge/memory-receipts/<nonce>` in one `git -c core.fsync=all update-ref --stdin` CAS transaction, and synchronize strictly the 2 canonical files (`<subdir>/records/<id>.json` and `<subdir>/INDEX.json`) without ever executing whole-worktree `git read-tree -u --reset`. Promotion and `RECOVER_PROMOTION` serialize via one exclusive lock. Process-crash atomicity (`SIGKILL`) is explicitly distinguished from storage power-loss durability.
9. **Descriptor-confined working-tree writes:** Working-tree mutations in `HostSessionBridge.confined_write_text` use POSIX `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` `dir_fd` traversal and pre/post `fstat` `(st_dev, st_ino)` checks (`fenced_file.py`), failing closed (`DESCRIPTOR_CONFINEMENT_UNAVAILABLE`) on unsupported platforms.
10. **No raw transcript, private key, or local DB commits:** Raw chat logs, unredacted tool dumps, private signing keys, credentials, and `.sqlite` index files are prohibited from canonical Git memory directories.
