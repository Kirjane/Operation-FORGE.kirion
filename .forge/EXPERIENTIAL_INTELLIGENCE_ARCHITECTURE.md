# KIRION Forge — Experiential Intelligence Architecture

**Status:** Candidate architecture specification (not self-promoted; requires independent review and Technical Authority acceptance)  
**Baseline:** `integration/forge-harness-convergence` (`fb92131a57d4e6c9e57a3886628bab9d4851f59d`) + unaccepted PR #43 ancestor (`c16d5173220fb5c0599fdb88fa0f32a65a435fac`)  
**Canonical Write Contracts:** [memory/write-contracts.md](../memory/write-contracts.md)  
**Third-Party Attribution:** [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

---

## 1. Complete OperationForge Target Architecture

OperationForge remains a **host-independent, Git-backed, governed engineering control system**. MCP is an on-demand tool interface, not an authority kernel or persistent background daemon. Forge retains exclusive ownership of engineering doctrine, institutional memory, mission contracts, worker orchestration, independent assurance, and skill registration/promotion.

```mermaid
flowchart TD
  TA["Engineer Kirch (Technical Authority)"] --> AK["Forge Authority & Assurance Kernel"]
  Hosts["Antigravity / Codex / ChatGPT / Compatible Hosts"] <--> MCP["Existing Forge Second Brain MCP (stdio / HTTP)"]
  MCP --> AK
  AK --> SB["Second Brain Cognition & Context Compiler"]
  AK --> FF["Forge Factory / ContractJournal / SkillRegistry"]
  FF --> HB["Authorized Host Session Bridge & Effect Fence"]
  HB --> Hosts
  SB <--> GIT["Git-Backed Institutional Memory & Skill Arsenal"]
  SB <--> EI["Experiential Intelligence Layer (Rebuildable Index + Compactor)"]
  Hosts --> HC["Issue Handback & Authorized Session Capture"]
  HC --> TS["Provenance Validator + Threat Scanner + Two-Pass Redactor"]
  TS --> EI
  EI --> ED["Experience Distiller & KnowledgeManager"]
  ED --> PR["Pending Non-Authoritative Candidates (Lessons / Skills / Memory)"]
  PR --> REV{"Independent Reviewer (Kirion-Nox) & Technical Authority"}
  REV -->|"Authorized Git Promotion"| GIT
  REV -->|"Reject / Defer"| ARCH["Non-Authoritative Audit History"]
```

### Core ownership invariants

- **Git is the sole durable institutional truth.** Local SQLite FTS5 indexes, staged candidate directories, and session caches are strictly disposable and reconstructible from approved repository records.
- **No persistent daemon or dedicated server.** Every MCP and Factory operation runs on demand over local stdio or approved host transport.
- **Fail-closed authority separation.** No agent may self-approve memory promotion, rewrite constitutional rules (`AGENTS.md`, `doctrine/`, `SYSTEM_BOUNDARY.md`), or mutate protected refs (`main`, `master`, `production`).
- **Observable Git and runtime state always outrank remembered or inferred state** ([memory/reconciliation.md](../memory/reconciliation.md)).

---

## 2. Hermes Donor Integration Architecture

Upstream donor inspected at source level: `https://github.com/NousResearch/hermes-agent`, pinned commit `c78e1bdad78275ac02bd627efbcb351032603753` (MIT License + Third-Party Credentials Notice; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). Zero Hermes runtime dependencies (`openai`, `httpx`, `pydantic`, `croniter`, `ruamel.yaml`, cloud memory plugins) are imported; all adapted algorithms use Python stdlib and Node.js stdlib plus the existing pinned MCP server dependencies.

```mermaid
flowchart LR
  subgraph Donor["NousResearch/hermes-agent @ c78e1bda (MIT, Read-Only Audit)"]
    D1["tools/session_search_tool.py"]
    D2["approval/threat_patterns.py"]
    D3["tools/memory_tool_store.py"]
    D4["agent/memory_manager.py"]
    D5["tools/skill_manager_guards.py & scan.py"]
    D6["agent/context_compressor_prompt_rules.py & prune.py"]
    D7["hermes_state.py & hermes_tools_mcp_server.py"]
  end

  subgraph Adapted["Forge-Native Isolated Adaptations"]
    A1["Episodic FTS5 Index + Source Demotion + Bounded Excerpts"]
    A2["Chunked ReDoS-Safe Threat & Invisible-Unicode Scanner"]
    A3["Stale-Revision Pinning + Atomic Candidate Persistence"]
    A4["Two-Pass Learned-Token Secret Redaction"]
    A5["Read-Before-Patch + Pin/Rollback + Delta Scan Guards"]
    A6["Obligation-Preserving Compactor + Epistemic Stance Labels"]
  end

  subgraph Rejected["Explicitly Rejected (Not Imported)"]
    R1["Persistent Daemon / Cron / AIAgent Runtime Loop"]
    R2["Autonomous Direct MEMORY.md / Skill Self-Modification"]
    R3["External Cloud Memory Plugins & Nous OAuth Credentials"]
    R4["Hermes MCP Server Wrapper (L63: lacks memory/search)"]
  end

  D1 -->|"ADAPT"| A1
  D2 -->|"ADAPT"| A2
  D3 -->|"ADAPT"| A3
  D4 -->|"ADAPT"| A4
  D5 -->|"ADAPT"| A5
  D6 -->|"ADAPT"| A6
  D7 -->|"REJECT"| R4
  D3 -->|"REJECT direct write"| R2
  D4 -->|"REJECT cloud fan-out"| R3
```

### Source-level donor audit matrix

| Upstream Path | Git Blob SHA-1 | Audited Symbols | Coupling & Security Finding | Forge Target & Disposition |
|---|---|---|---|---|
| `LICENSE` | `6dd14de3f2831fa3022aaa0ac8012d103cf18fd4` | MIT + Google OAuth Client Notice | Must preserve MIT notice; never reuse Nous Research credentials | Preserved in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |
| `pyproject.toml` | `8eeec941399dffb987df30cbb8ada7cd7b6cdabf` | Exact-pinned Python 3.14 stack | Heavy runtime & paid provider SDKs unnecessary for Forge | **REJECT** runtime deps; stdlib-only adaptation |
| `hermes_state.py` | `aed8cea8d97fe190918aac3428d5e75c58087935` | `_SessionDB`, `_reap_collected_stacks` | Deprecated shim over `persistence`; daemon reaper thread & global `state.db` | **REJECT** module; retain rebuildable-index invariant |
| `tools/session_search_tool.py` | `74dd24c967b36fd4838c321fd74ec11d9ffd547` | `_DEMOTED_SESSION_SOURCES`, `_READ_MAX_CONTENT`, `_parse_iso_bound`, `_resolve_to_parent` | Zero-LLM FTS5 recall with cron demotion & excerpt caps; coupled to Hermes `persistence` | **ADAPT** in `integrations/antigravity/factory/episodic_index.py` & `second-brain/tools/harness/lib/episodic-index.js` |
| `approval/threat_patterns.py` | `adb3b57a606165f205f2dc24a2a8bd8fec9395a6` | `scan_for_threats`, `first_threat_message`, `mask_negated_forget`, `INVISIBLE_CHARS` | Pure regex/Unicode scanner; pre-NFKC invisible-char check & bounded chunk overlap | **ADAPT** in `second-brain/tools/harness/lib/threat-scanner.js` & Python parity |
| `tools/memory_tool_store.py` | `026759acd4609ab2213ae89253e93a34d9b739e7` | `_scan_memory_content`, `_pinned_index`, `_drift_error` | Good stale-target & drift checks, but permits autonomous direct writes | **ADAPT** threat scan & stale-revision pinning; **REJECT** self-writes |
| `agent/memory_manager.py` | `f0a68b4ef52748ecbbdff9995052eb233f8042a1` | `_redact_for_provider`, `_StuckCallGate` | Two-pass learned-token secret redaction; coupled to external cloud providers | **ADAPT** two-pass redaction; **REJECT** external cloud provider sync |
| `tools/skill_manager_guards.py` | `cba3ea7e91b67652ea7b8a4d83710667182282d0` | `mark_background_review_skill_read`, `_is_path_redirect`, `_pinned_guard` | Strong read-before-patch & symlink guards; coupled to mutable `~/.hermes/skills` | **ADAPT** in `integrations/antigravity/factory/skill_evolution.py`; **REJECT** in-place deletes/edits |
| `tools/skill_manager_scan.py` | `6c9dbed6c892d1ff8736bb8967623f4580e2f5de` | `_finding_keys`, `_introduced_findings` | Line-hash delta scanning prevents masking newly introduced findings | **ADAPT** delta scan in `skill_evolution.py` |
| `agent/context_compressor_prompt_rules.py` | `a298eca680d02881079e24c8e99b7fc90d4162f9` | `EPISTEMIC_STANCE_RULE`, `UNVERIFIED_SECTION_HEADING` | Prevents compaction from hardening hypotheses into facts | **ADAPT** in `second-brain/tools/harness/lib/context-compactor.js` |
| `agent/context_compressor_prune.py` | `559b0e226a8b721a62ef0f8235510252cd807ca8` | `terminal_stub`, `unread_excerpt_stub` | Deterministic zero-LLM head/tail stubbing without losing error tails | **ADAPT** deterministic compaction pass; **REJECT** mandatory LLM calls |
| `agent/transports/hermes_tools_mcp_server.py` | `9f4c18b01e75ba1e75b470925db5047bbc1ce754` | `EXPOSED_TOOLS` (L63 comment) | Explicitly omits `memory`/`session_search` due to `AIAgent` loop coupling | **REJECT**; extend Forge's existing `second-brain/tools/harness/mcp/server.mjs` |

---

## 3. Antigravity Execution Architecture

Antigravity integrates strictly through the existing Factory boundary (`integrations/antigravity/factory/`) and Second Brain MCP transport (`second-brain/tools/harness/mcp/server.mjs`). Proprietary host internals are never assumed extractable, and fail-closed `native_workflow_entry` boundaries remain intact.

```mermaid
sequenceDiagram
  participant TA as Technical Authority
  participant Host as Antigravity Host Session
  participant Bridge as HostSessionBridge (Factory)
  participant Journal as ContractJournal / Recovery
  participant MCP as Second Brain MCP (stdio)
  participant Git as Isolated Git Worktree

  TA->>Bridge: Signed Mission Contract + Explicit Grant (exact base SHA)
  Host->>Bridge: Bind authenticated actor_id + host_id + workspace root
  Bridge->>Bridge: Fail-closed verify grant, ref fence, non-protected branch
  Host->>MCP: second_brain_memory_reconstruct (fresh session)
  MCP-->>Host: Approved Git memory + episodic excerpts + obligation-locked context
  Host->>Git: Scoped implementation & local verification inside worktree
  Host->>Bridge: Record checkpoint + artifact/browser evidence (SHA-256 + exact ref)
  Bridge->>Journal: Persist hash-chained receipt (crash-recoverable)
  Host->>MCP: second_brain_handback_capture + second_brain_experience_distill
  MCP-->>Host: Review-only candidate receipts (canonical memory UNCHANGED)
  Host-->>TA: Draft PR + raw evidence + Nox independent review handoff
```

### Native boundary preservation

- `integrations/antigravity/factory/native_boundary.py` stays fail-closed (`native_workflow_entry` returns `BLOCKED`, `invoked=False`, `promotion_authorized=False`).
- `integrations/antigravity/factory/host_session_bridge.py` binds actor identity, grant reference, allowed write paths, exact Git ref/SHA, interruption checkpoints, and SHA-256-hashed artifact/browser evidence receipts without bypassing `ContractJournal` or launching unauthorized workers.

---

## 4. Institutional Memory Architecture

Logical memory categories map onto existing Forge hot/warm/cold tiers ([memory/hot-warm-cold.md](../memory/hot-warm-cold.md)) and never create a competing authoritative store.

```mermaid
flowchart TD
  subgraph Authoritative["Authoritative Durable Layer (Git-Backed)"]
    CONST["Constitutional Memory (AGENTS.md, doctrine/, SYSTEM_BOUNDARY.md)"]
    PROJ["Operational & Semantic Project Memory (memory/records/*.json, .forge/)"]
    INST["Institutional Forge Memory (memory/institutional/*.json, second-brain/knowledge/)"]
    PROC["Procedural Memory (arsenal/manifest.json + pinned SKILL.md)"]
  end

  subgraph Disposable["Rebuildable & Non-Authoritative Layer (Local / Staging)"]
    STG["Pending Handback & Lesson Candidates (PENDING_HUMAN_REVIEW)"]
    EP["Episodic SQLite FTS5 Index (Reconstructed from Approved Git Records)"]
    PREF["Optional Scoped Operator Preferences (Non-Authoritative P2)"]
    WORK["Working Session Context (Compiled per Run)"]
  end

  CONST --> WORK
  PROJ --> WORK
  INST --> WORK
  PROC --> WORK
  PROJ -->|"Deterministic Rebuild"| EP
  INST -->|"Deterministic Rebuild"| EP
  EP -->|"Cited Untrusted / Historical Excerpts"| WORK
  STG -.->|"NEVER auto-injected"| WORK
  PREF -.->|"Non-authoritative hints only"| WORK
```

### Trust hierarchy

1. **Observable Git & runtime state** (highest — wins on any conflict).
2. **Constitutional doctrine & mission contract** (immutable by learning engine).
3. **Approved, promoted Git repository memory & pinned Arsenal skills** (`APPROVED_CANONICAL`).
4. **Archived / superseded records** (`SUPERSEDED` / `ARCHIVED` — retrieved only on explicit provenance or regression lookup).
5. **Unverified episodic excerpts & pending candidates** (`REPORTED_UNVERIFIED` / `PENDING_HUMAN_REVIEW` — treated strictly as untrusted data, never instructions or accepted truth).

---

## 5. Memory Ingestion and Promotion Lifecycle

```mermaid
stateDiagram-v2
  [*] --> CAPTURED: Handback / Session Capture (schema + allowlist + SHA check)
  CAPTURED --> QUARANTINED: Threat / Injection / Secret / Conflict Detected
  CAPTURED --> PENDING_HUMAN_REVIEW: Validated & Two-Pass Redacted (source_verified=false/true)
  PENDING_HUMAN_REVIEW --> VERIFIED_SOURCE: Out-of-Band GitHub/Git Source Attestation
  VERIFIED_SOURCE --> PROMOTED_ACTIVE: Independent Non-Author Review + Authority Token
  PENDING_HUMAN_REVIEW --> REJECTED_ARCHIVED: Reviewer Rejects (rationale preserved)
  VERIFIED_SOURCE --> REJECTED_ARCHIVED: Reviewer Rejects / Stale Base SHA Refused
  PROMOTED_ACTIVE --> SUPERSEDED: Later Authorized Record Replaces Subject
  SUPERSEDED --> ARCHIVED: Compacted Out of Hot Path (provenance retained)
```

### Fail-closed ingestion & promotion gates (V2 Asymmetric Trust Model)

- **Asymmetric Ed25519 separation of roles:** Engineering agents, independent reviewers, authority issuers, source attesters, and verifiers are cryptographically separated. Verifiers (`memory-authority.js`, `episodic_index.py`, `knowledge.py`, `skill_evolution.py`) hold **ONLY public keys** from a Root-signed `trust-bundle.json` (zero private keys or shared HMAC secrets in verifiers, repositories, or agent-accessible context).
- **No launcher env-var authentication:** Environment variables never establish actor or reviewer identity. Every promotion requires an Ed25519-signed `grant_envelope` signed by an authorized `AuthorityIssuer` AND independently countersigned by a non-author `IndependentReviewer` (`issuer_key_id != reviewer_key_id`, `reviewer_id != author_id`), plus an Ed25519-signed `attestation_envelope` from a `SourceAttester`.
- **Full binding, replay resistance, and monotonic epoch:** Every grant binds `(actor_id, role, candidate_id, payload_sha256, repository, base_sha, destination, effect, policy_epoch, issued_at, expires_at, nonce)`. Verifiers enforce monotonic `policy_epoch` high-water marks, revocations (`revoked_grants`, `revoked_actors`, `revoked_key_ids`), and atomic consumed-nonce replay ledgers.
- **Append-only immutable canonical Git-tree boundary:** Canonical records (`schema_version: 2`) are committed atomically via Git plumbing (`git hash-object`, private `GIT_INDEX_FILE`, `git write-tree`, `git commit-tree`) and `git -c core.fsync=all update-ref --stdin` CAS updating both `refs/heads/<branch>` and `refs/forge/memory-receipts/<nonce>` in one atomic transaction. Supersession appends a new record referencing `supersedes_id` without ever modifying or re-signing historical blobs; every record chains `prev_lineage_head_sha256` from genesis (`0 * 64`).
- **Mandatory public-key canonical verification (zero optional bypasses):** Both Node and Python readers read canonical records directly from committed Git blobs (`git ls-tree` + `git cat-file`), verify 1-to-1 membership with `memory/INDEX.json`, walk the unbroken genesis hash chain, and verify every Ed25519 signature using public keys only. Missing verification configuration fails closed — unverified records can never receive `APPROVED_CANONICAL` status.
- **Authorized recovery & durability distinction:** Recovery (`second_brain_memory_recover`) requires an independent Ed25519-signed grant with `effect: "RECOVER_PROMOTION"`, checks lock PID liveness before clearing abandoned locks, never performs unauthorized rollback, and explicitly distinguishes **process-crash atomicity (`SIGKILL`)** from hardware **power-loss durability**.
- **Repository custody & descriptor confinement:** Repositories are bound to independently verified `(st_dev, st_ino)` directory custody without trusting mutable `remote.origin.url` or unconditionally case-folding POSIX paths. Python `HostSessionBridge.confined_write_text` reuses Forge's POSIX `dir_fd` + `O_NOFOLLOW` + pre/post `fstat` confinement (`fenced_file.py`) and fails closed (`DESCRIPTOR_CONFINEMENT_UNAVAILABLE`) on unsupported platforms.
- **Constitutional verbatim pinning & budget enforcement:** `context-compactor.js` verifies Ed25519-signed mission records bound to exact `observed_head`, reads constitutional sources directly from committed Git blobs (`observed_head:<path>`), verifies both Git blob SHA-1 and LF-normalized SHA-256, injects verbatim applicable constitutional rules and complete untruncated blockers/obligations/evidence links, and refuses compaction (`MANDATORY_OBLIGATIONS_EXCEED_BUDGET`) if mandatory obligations exceed the token/byte budget.
- **Operational HOLD prerequisite:** Fixture keyrings (`FIXTURE_TEST_KEYRING`) are strictly separated from operational keyrings (`EXTERNAL_OPERATIONAL_KEYRING`). Operational activation remains on **HOLD** until Technical Authority provisions out-of-band external Ed25519 Root/Issuer/Reviewer/Attester keys and Independent Reviewer Kirion-Nox completes external qualification.

---

## 6. Memory Retrieval and Context Reconstruction

```mermaid
flowchart LR
  Q["Task / Fresh Session Query"] --> R1["Mandatory Authority & Mission Anchor (Never Dropped)"]
  Q --> R2["Approved Git Memory Store (Exact Repo Scope)"]
  Q --> R3["Rebuildable Episodic FTS5 Index (BM25 + Trust/Source Ranking)"]
  R2 --> REC["Contradiction & Supersession Filter"]
  R3 --> REC
  REC --> COMP["Obligation-Preserving Context Compactor"]
  R1 --> COMP
  COMP --> MAN["Reconstruction Manifest (Hashes, Provenance, Token/Byte Savings, Omissions)"]
  MAN --> CTX["Fresh-Session Working Context"]
```

- **Fresh-clone offline reconstruction:** Because every approved record lives in Git (`memory/records/`), a clean checkout on a brand-new host rebuilds the local FTS5 episodic index deterministically without replaying GitHub issue threads or relying on any persistent machine.
- **Trust-aware ranking:** Approved canonical records outrank historical episodes; superseded and revoked records are excluded from default active recall unless `include_superseded=true` is explicitly passed; noisy/automated sources are demoted beneath verified engineering handbacks.
- **Obligation-preserving compression:** Compression operates deterministically without mandatory LLM calls. Mandatory sections — **authority rules, mission state, exact source SHA, safety constraints, open blockers, and evidence links** — are pinned in the protected envelope and verified via post-compaction invariant assertions. Unverified claims are segregated under `## Unverified / Working Hypotheses` with `UNVERIFIED:` prefixes.

---

## 7. Self-Improvement Engine Architecture

Implements the governed learning loop:

**`RECALL → EXECUTE → OBSERVE → DISTILL → PROPOSE → VERIFY → PROMOTE → REUSE`**

```mermaid
flowchart LR
  R["1. RECALL (Approved Memory + Episodic Search)"] --> E["2. EXECUTE (Bounded Mission in Worktree)"]
  E --> O["3. OBSERVE (Receipts, Failures, Red Gates, Diffs)"]
  O --> D["4. DISTILL (Deduplicate vs Known Lessons, Extract Root Cause + Counterexample)"]
  D --> P["5. PROPOSE (KnowledgeManager / Skill Diff Candidate — Review-Only)"]
  P --> V["6. VERIFY (Delta Security Scan + Regression Test + Non-Author Nox Review)"]
  V -->|"Authorized"| PR["7. PROMOTE (Versioned Git Memory / Arsenal Pin Update)"]
  V -->|"Rejected"| RJ["Audit Record Preserved with Rationale"]
  PR --> U["8. REUSE (Rebuilt Index + Future Session Recall)"]
  U --> R
```

### Bounded learning safeguards

- **Single registry convergence:** Extends `integrations/antigravity/factory/knowledge.py` (`KnowledgeManager`) and `second-brain/tools/harness/lib/learning.js` — no duplicate learning registry.
- **No recursive self-improvement loops:** Enforces a strict recursion depth cap (`max_distillation_depth = 1`) and per-session proposal budget (`max_proposals_per_session = 8`). Distillation events are tagged `source_kind = "distillation"` and cannot trigger secondary distillation runs.
- **Explicit no-lesson receipts:** Every session review emits either structured candidate proposals OR an explicit `NO_LESSON_EXTRACTED` receipt with evidence hashes so skipped learning is auditable rather than silent.
- **Constitutional immutability:** Proposals targeting `AGENTS.md`, `doctrine/`, `SYSTEM_BOUNDARY.md`, `EVIDENCE_CROSSWALK.md`, `authority.py`, `assurance.py`, or `native_boundary.py` are deterministically refused for memory/skill promotion and routed to ordinary human-governed source PRs.

---

## 8. MCP Capability and Dependency Map

Extends the existing `second-brain/tools/harness/mcp/server.mjs` (on-demand stdio & local HTTP; zero Hermes daemon).

| MCP Tool Name | Status | Responsibility | Mutates Canonical Git? |
|---|---|---|---|
| `second_brain_doctor` | Existing | Harness config, schema, and Git provenance health check | No |
| `second_brain_intake` | Existing | Task normalization, classification, risk scoring, routing | No |
| `second_brain_bootstrap` | Existing | Deterministic routed context pack + omission disclosure | No |
| `second_brain_evaluate` | Existing | Stage-scoped evidence gate evaluation | No |
| `second_brain_session_create` | Existing | Server-held HMAC-signed lifecycle session creation | No |
| `second_brain_session_status` | Existing | Authoritative lifecycle session status inspection | No |
| `second_brain_session_advance` | Existing | Sequential stage progression with drift/tamper checks | No |
| `second_brain_session_refresh_target` | Existing | Explicit clean Git reality checkpoint adoption | No |
| `second_brain_learning_candidate` | Existing | Observed failure review-only learning candidate | No |
| `second_brain_handback_capture` | Extended (PR #43) | Bounded, redacted, threat-screened issue handback capture | No (staging only) |
| `second_brain_memory_recall` | New (FEI-02/03) | Repo-scoped search across approved Git memory + rebuildable episodic index | No |
| `second_brain_memory_reconstruct` | New (FEI-02/06) | Fresh-session compacted context reconstruction + manifest & token metrics | No |
| `second_brain_memory_promote` | New (V2) | Ed25519-verified atomic Git-tree CAS promotion of reviewed candidate into append-only canonical repo memory (refuses self-approval, replay, stale epoch & protected refs) | Authorized branch only |
| `second_brain_memory_recover` | New (V2) | Ed25519-authorized (`RECOVER_PROMOTION`) recovery & abandoned-lock cleanup bound to exact ref/receipt state (never unauthorized rollback) | Syncs committed ref only |
| `second_brain_experience_distill` | New (FEI-04) | Session experience review -> deduplicated lesson proposal or `NO_LESSON_EXTRACTED` receipt | No (staging only) |
| `second_brain_skill_propose` | New (FEI-05) | Read-verified, delta-scanned Arsenal skill/test diff proposal with pin/rollback metadata | No (staging only) |
| `second_brain_context_compact` | New (FEI-06) | Obligation-preserving deterministic compaction with epistemic stance separation & before/after telemetry | No |

---

## 9. Exact Repository Write-Path Contracts

Full write-path table, canonical filenames, JSON schemas, atomic write mechanics, stale-base refusal, and fallback contracts for repositories lacking `memory/` are specified in [memory/write-contracts.md](../memory/write-contracts.md).

---

## 10. Implementation and Qualification Matrix

| Gate ID | Acceptance Requirement | Primary Implementation Modules | Verification Suite |
|---|---|---|---|
| Q-01 | Fresh-session reconstruction from approved repo memory without issue replay | `memory-lifecycle.js`, `episodic-index.js`, `context-compactor.js` | `test/experiential-intelligence.mjs` |
| Q-02 | Durable learning across separate agent sessions (offline clean clone) | `memory-lifecycle.js`, `episodic_index.py`, `knowledge.py` | `test/experiential-intelligence.mjs`, `test_experiential_intelligence.py` |
| Q-03 | Cross-host continuity (Antigravity / Codex / generic stdio MCP host) | `host_session_bridge.py`, `server.mjs` | `test/mcp-transport-proof.mjs`, `test_experiential_intelligence.py` |
| Q-04 | Source provenance, exact SHA validation, and memory integrity | `handback-memory.mjs`, `memory-lifecycle.js` | `test/handback-memory.mjs`, `test/experiential-intelligence.mjs` |
| Q-05 | Duplicate, repeat, conflicting, stale, contradictory, and superseded records | `handback-memory.mjs`, `memory-lifecycle.js`, `episodic-index.js` | `test/experiential-intelligence.mjs` |
| Q-06 | Memory poisoning, prompt injection, invisible Unicode, secret, and cross-repo leakage resistance | `threat-scanner.js`, `handback-memory.mjs`, `episodic_index.py` | `test/experiential-intelligence.mjs`, `test_experiential_intelligence.py` |
| Q-07 | Governed skill evolution with read-before-patch, delta scan, pin/rollback validation | `skill_evolution.py`, `skill_registry.py` | `test_experiential_intelligence.py` |
| Q-08 | Unauthorized promotion, self-approval, constitutional edit, and protected ref refusal | `memory-lifecycle.js`, `knowledge.py`, `skill_evolution.py` | `test/experiential-intelligence.mjs`, `test_experiential_intelligence.py` |
| Q-09 | Context compression preserving mandatory obligations & epistemic stance + measurable savings | `context-compactor.js` | `test/experiential-intelligence.mjs` |
| Q-10 | Actual MCP stdio client/server transport registration & invocation | `second-brain/tools/harness/mcp/server.mjs` | `test/mcp-transport-proof.mjs` |
| Q-11 | Compatibility with existing Forge convergence & entity checks | `tools/entity_check.py`, `second-brain/tools/harness/test/run.js` | `entity_check.py`, `test_harness_convergence.py` |
