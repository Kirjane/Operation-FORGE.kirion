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

### Fail-closed ingestion & promotion gates (V3 Anchored Asymmetric Trust Model)

- **Maintained-library Ed25519 + strict validation (CR-01):** Node (`node:crypto`) and Python (`cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey`) verify all signatures with explicit rejection of all 8 small-order/identity torsion points, non-canonical field encodings (`y >= 2^255 - 19`), off-curve points, and non-canonical scalars (`S >= L`). Verification modules hold **zero** private-key signing or keygen routines.
- **Strict principal & key separation (CR-02):** Distinct `key_id` entries cannot alias identical `public_key_hex`; conflicting role assignments and root-key reuse fail closed at enrollment. Both `PROMOTE_MEMORY` and `RECOVER_PROMOTION` require independent `AuthorityIssuer` and independent non-author `Reviewer` principals (`issuer_key_id != reviewer_key_id`, `issuer_pub != reviewer_pub`, `issuer_id != reviewer_id`).
- **Protected Root Trust Anchor & freshness (CR-03):** Root public-key legitimacy is established via an independently provisioned, owner-only (`0600` on POSIX) `root-trust-anchor.json` (`PSB_ROOT_TRUST_ANCHOR_FILE`) pinning disjoint `operational_root_fingerprints`, `fixture_root_fingerprints`, and `minimum_policy_epoch`. Self-declared `trust_mode` is never trusted without matching the anchor fingerprint. Receipts explicitly distinguish `OFFLINE_SIGNATURE_AND_PINNED_EPOCH_ONLY` vs `CURRENT_REVOCATION_CHECKPOINT_VERIFIED`.
- **Normative RFC 8785 JCS & full capture payload binding (CR-04):** Shared Node (`canonical-json.js`) and Python (`canonical_json.py`) serializers enforce identical UTF-16 code-unit key ordering, safe-integer-only numbers, duplicate-key rejection, and domain-separation prefixes (`FORGE-V3-*`). Agent capture signatures bind the complete handback payload (`records_sha256`, `subject_key`, `supersedes_id`, `source_updated_at`); unsigned captures remain `UNAUTHENTICATED_NON_AUTHORITATIVE` and cannot be promoted.
- **Canonical completeness & historical revocations (CR-05):** Root-signed terminal `lineage_checkpoints` detect coordinated record + index omission (`CANONICAL_LINEAGE_OMISSION_OR_TRUNCATION`). Explicit `revoked_records` mark historical records `REVOKED` without mutating immutable Git blobs.
- **Transaction-scoped recovery preserving unrelated engineering work (CR-06):** Whole-worktree `git read-tree -u --reset` is eliminated. Both promotion and dual-signed `RECOVER_PROMOTION` serialize via one exclusive lock and sync strictly the exact 2 canonical paths (`<subdir>/records/<id>.json` and `<subdir>/INDEX.json`), leaving unrelated tracked edits, staged index entries, and untracked files byte-for-byte untouched.
- **Complete Git metadata custody & crash-safe replay ledger (CR-07 & CR-08):** Verifies non-symlink `(st_dev, st_ino)` custody across `repo_root`, `.git`, `.git/config` (rejecting dangerous hooks/fsmonitor directives), `.git/refs`, `.git/objects`, and `.git/HEAD`, plus hardened Git execution (`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c protocol.ext.allow=never`). Cross-process replay & epoch ledgers support dead-PID abandoned-lock recovery and fail closed on corrupt ledger files.
- **Single-snapshot context reconstruction & exact final budget (CR-09):** `reconstructFreshSessionContext` pins ONE immutable `snapshotSha` across memory load, obligation derivation, and episodic rebuild (detecting concurrent `HEAD` drift), requires every present mandatory constitutional source (`AGENTS.md`, `SYSTEM_BOUNDARY.md`, `EVIDENCE_CROSSWALK.md`), and enforces `Buffer.byteLength(finalRendered, 'utf8') <= maxBytes` across all formatting and metadata.
- **Operational HOLD prerequisite:** Fixture keyrings (`FIXTURE_TEST_KEYRING`) require explicit opt-in (`PSB_ALLOW_FIXTURE_TRUST=1`) and are always rejected under `PSB_REQUIRE_OPERATIONAL_AUTHORITY=1`. Operational activation remains on **HOLD** until Technical Authority provisions out-of-band external Ed25519 keys and Kirion-Nox completes independent qualification.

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
| Q-10 | Actual MCP stdio client/server transport registration & invocation (incl. strict signed-JSON ingress checks) | `second-brain/tools/harness/mcp/server.mjs` | `test/mcp-transport-proof.mjs` |
| Q-11 | Compatibility with existing Forge convergence & entity checks | `tools/entity_check.py`, `second-brain/tools/harness/test/run.js` | `entity_check.py`, `test_harness_convergence.py` |

---

## 11. Iteration V Security & Lifecycle Guarantees

1. **OS-Isolated Trust Anchor & Content-Bound Policy Revisions:** Operational authority (`EXTERNAL_OPERATIONAL_KEYRING`) requires a Root Trust Anchor owned by a distinct OS UID and non-writable by the executor (`ISOLATED_NON_WRITABLE_DISTINCT_UID`), an active freshness checkpoint bound to `(policy_epoch, policy_digest_sha256, revocation_list_sha256)`, and explicit 4-level `trust_assessment` separating signature validity, time-window validity, freshness verification, and genuine operational authority.
2. **Normative Signed-JSON Contract Across Node, Python & Live MCP Ingress:** Strict integer-only lexical grammar (`^(?:0|-?[1-9]\d*)$` rejecting `1.0`, `0.0`, `-0.0`, `1e2`, `1E0`), prototype-hazard key denial (`__proto__`, `constructor`, `prototype`), null-prototype parsing, and raw `*_envelope_json` validation at live MCP stdio/HTTP ingress.
3. **Authenticated Prefix Checkpoint + Authorized Append Progression:** Canonical memory verification validates a Root-signed prefix checkpoint `(prefix_seq, prefix_head_sha256)`, uninterrupted hash-chained authorized append records (`m >= prefix_seq`), monotonic Git commit ancestry (`git merge-base --is-ancestor`), complete provenance authentication (`source.url`, `base_sha_at_promotion`, `branch_at_promotion`, `target_subdir`, `promoted_at`), and a local monotonic SQLite lineage floor (`lineage_floors`) so repeated multi-session promotions never break subsequent reads while still detecting prefix omission, trailing rollback, and history forks.
4. **Shared Transactional SQLite WAL Replay Ledger & Scoped Recovery Leases:** Node (`node:sqlite`) and Python (`sqlite3`) share one kernel-locked SQLite WAL database (`authority-replay-ledger.sqlite`, `BEGIN IMMEDIATE`, `PRAGMA quick_check`) for `(epoch, policy_digest_sha256)`, `consumed_nonces`, `lineage_floors`, and `op_leases` (eliminating custom `.lock` reclamation races and binding recovery strictly to `existing.tx_id === grant.tx_id`). Scoped canonical sync rejects staged, unstaged, and untracked conflicts at canonical memory paths without disturbing unrelated engineering work.
5. **Continuous Held-FD Git Metadata Custody & Protected Constitutional Manifests:** Governed promotions hold open descriptors across `repo_root`, `.git`, `.git/config` (verifying `config_sha256` and banning `include`/`includeIf`), `.git/refs`, `.git/objects`, and `.git/hooks` (requiring zero active non-`.sample` hooks). Context reconstruction validates Root-signed `constitutional_manifests` independent of current repository file presence so deleted mandatory constitutional files fail closed unless explicitly superseded via `authorized_removals`.
6. **Complete Offline Zero-Skip Qualification Delivery:** CI packages the exact Git bundle, exact source archive, pinned `package-lock.json`, offline `python-wheels/` (`cp310`–`cp313` Linux x86_64), `mcp-node-modules.tar.gz`, `DEPENDENCY_MANIFEST.json`, and a zero-skip 7-gate `run_qualification.sh` with explicit non-loopback network-isolation detection verified under `--network none`.

---

## 12. Iteration VI Composition Hardening (`V-NX-01`–`V-NX-08`)

1. **Full Ancestor-Chain Trust-Anchor Isolation (`V-NX-01`):** Operational authority walks every ancestor directory from `/` down to `root-trust-anchor.json` (`euid != 0 && uid != 0`, no symlinks, `st.uid != executor`, `mode & 022 == 0`, `!W_OK`) in both Node and Python.
2. **Stateless On-Demand External Freshness Reference (`V-NX-02`/`V-NX-06`):** Explicit 4-state freshness classification (`HISTORICALLY_AUTHENTIC_UNVERIFIED_FRESHNESS`, `LOCALLY_MONOTONIC_OBSERVED`, `EXTERNALLY_FRESH_WITHIN_WINDOW`, `FRESHNESS_UNAVAILABLE_OR_STALE`) backed by short-lived Root-signed `freshness_reference` (`max_freshness_window_ms`) pinning policy digest, lineage floor, grant watermark, and constitutional version without any persistent daemon.
3. **Single Authoritative Git Commit Point & Resumable Kernel Lock (`V-NX-07`/`V-NX-04`):** Git atomic ref CAS (`refs/heads/<branch>` + `refs/forge/memory-receipts/<nonce>`) is the sole canonical commit boundary. Recovery reconciles committed Git promotion nonces and `lineage_floors` atomically into SQLite before reporting success (`security_state_reconciled: true`). Kernel-managed SQLite `BEGIN EXCLUSIVE` per-repo locks eliminate `isPidAlive()` and PID-reuse heuristics while allowing interrupted `RECOVER` operations to safely resume under exact `tx_id`.
4. **Actual Executor Confinement Boundary (`V-NX-05`):** Source-level `verifyExecutorConfinement` enforces dedicated non-root UID, `0700`/`0600` exclusive repo + `.git` custody, safe ancestors to `/`, and pinned `GIT_DIR`/`GIT_WORK_TREE`, cleanly separated from OS UID deployment prerequisites.
5. **Strict Raw Serialized-Envelope MCP Ingress & Constitutional Transitions (`V-NX-03`/`V-NX-08`):** Governed MCP tools accept strictly raw `*_envelope_json` strings (eliminating JSON-RPC `JSON.parse()` normalization bypasses). Constitutional transitions enforce explicit `authorized_removals` for every removed source, verbatim rule carry-forward into `superseded_by` (or explicit `retired_rule_ids`), and version/freshness pinning.
