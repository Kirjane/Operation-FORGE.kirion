# Project Second Brain — Cognition Harness MCP

Tool-only MCP adapter for the machine-enforced cognition harness runtime.

This is deliberately **not** an Obsidian automation dependency. Obsidian remains the human editing/visualization surface; the Markdown/Git repository is cognition truth; this server exposes deterministic routing, context compilation, lifecycle gates, target-reality checkpoints, and failure-learning candidates to an MCP-capable agent.

## Security model

The MCP process owns lifecycle state. Agents receive `session_id`, not authority to rewrite the persisted lifecycle envelope.

Lifecycle files are stored outside the vault by default:

```text
~/.project-second-brain/harness-state
```

Override with `PSB_HARNESS_STATE_DIR`.

Set a server-held signing key before starting:

```text
PSB_HARNESS_SESSION_KEY=<high-entropy-secret>
```

Without it the server refuses to start unless `PSB_MCP_INSECURE_DEV=1` is explicitly set for disposable local testing.

If tasks refer to target repositories, configure an allowlist using the platform path delimiter:

```text
PSB_HARNESS_ALLOWED_REPO_ROOTS=<allowed-root-1><delimiter><allowed-root-2>
```

A task cannot probe a repository outside those roots.

HTTP binds to `127.0.0.1` by default. A non-loopback bind additionally requires:

```text
PSB_MCP_BEARER_TOKEN=<secret>
PSB_MCP_ALLOWED_HOSTS=example.internal,another.example
```

For an Internet-facing production deployment, terminate TLS and use a proper OAuth/auth gateway rather than treating the static bearer option as the final identity architecture.

## Install

From this directory:

```text
npm ci --ignore-scripts
```

The package pins the MCP v2 server/node adapters and Zod via committed `package-lock.json`. MCP v2 implements protocol revision `2026-07-28`. All governed signed authority envelopes (`author_signature_envelope_json`, `grant_envelope_json`, `attestation_envelope_json`, `recovery_grant_envelope_json`, `mission_envelope_json`) MUST be supplied exclusively as strict raw serialized JSON strings (pre-parsed JSON-RPC object inputs are rejected so transport `JSON.parse()` cannot normalize `1.0`/`1e2` or drop duplicate keys) and are validated against the strict integer-only canonical JSON contract.

## Run locally over stdio

```text
PSB_HARNESS_SESSION_KEY=<secret> npm run stdio
```

The protocol owns stdout. Server diagnostics go to stderr only.

## Run local Streamable HTTP

```text
PSB_HARNESS_SESSION_KEY=<secret> npm start
```

Default endpoints:

```text
GET  http://127.0.0.1:4318/health
MCP  http://127.0.0.1:4318/mcp
```

Override the port with `PSB_MCP_PORT` or `PORT`.

## FCI-M01 bootstrap context disclosure

The `second_brain_bootstrap` tool returns `structuredContent.context_manifest.omitted_optional` and **always** places `truncated=YES`, `omitted_optional=N` and `WARNING: NOT LOADED` with bounded source paths in its plain-text response whenever optional context was omitted. This warning applies even when a LOW/MEDIUM/HIGH partial context is permitted by a WARN gate and the overall verdict is `PASS`. When mandatory sources are missing and compilation is `BLOCKED`, the text states `REQUIRED CONTEXT NOT LOADED`. Do not infer current project rules or test results from those sources. The no-dependency harness unit suite checks this response builder and the server wiring; the integrated entity check also verifies MCP adapter syntax. **A full installed MCP client/transport interaction is not part of these fixture tests.**

## Canonical agent flow

```text
second_brain_doctor
        ↓
second_brain_intake
        ↓
second_brain_bootstrap
        ↓
agent reads compiled routed context
        ↓
second_brain_session_create
        ↓
BOOTSTRAP
        ↓
second_brain_session_advance → PRE_DESIGN
        ↓
second_brain_session_advance → PRE_IMPLEMENTATION
        ↓
implementation changes target repository
        ↓
commit + clean intended target state
        ↓
second_brain_session_refresh_target
        ↓
verification evidence
        ↓
second_brain_session_advance → PRE_DELIVERY
        ↓
POST_DEPLOY / POST_VERIFY when applicable
```

The server rejects:

- ambiguous task classification;
- missing required Second Brain sources;
- inaccessible target Git reality;
- out-of-allowlist repository paths;
- lifecycle stage skipping;
- stale task/runtime/context fingerprints;
- tampered lifecycle envelopes or event chains;
- unacknowledged target-repository drift;
- adoption of a dirty target worktree;
- missing required evidence capabilities;
- primary user journeys without observed runtime PASS;
- deployment claims without exact-state observation.

## Exposed tools

- `second_brain_doctor`
- `second_brain_intake`
- `second_brain_bootstrap`
- `second_brain_evaluate`
- `second_brain_session_create`
- `second_brain_session_status`
- `second_brain_session_advance`
- `second_brain_session_refresh_target`
- `second_brain_learning_candidate`
- `second_brain_handback_capture`
- `second_brain_memory_recall`
- `second_brain_memory_reconstruct`
- `second_brain_memory_promote`
- `second_brain_memory_recover`
- `second_brain_experience_distill`
- `second_brain_skill_propose`
- `second_brain_context_compact`

There is intentionally no MCP `reset_session` tool. Resetting an authoritative lifecycle is an operator action, not an agent convenience.

## On-demand client registration (no persistent daemon required)

Register over local stdio in any compatible MCP host (Antigravity, Codex, Claude/MCP clients) without running a persistent Hermes process or dedicated server:

```json
{
  "mcpServers": {
    "forge-second-brain": {
      "command": "node",
      "args": ["second-brain/tools/harness/mcp/server.mjs", "--stdio"],
      "env": {
        "PSB_HARNESS_SESSION_KEY": "<high-entropy-secret>",
        "PSB_MEMORY_ALLOWED_REPOSITORIES": "Kirjane/Operation-FORGE.kirion",
        "PSB_HARNESS_ALLOWED_REPO_ROOTS": "<absolute-allowed-repo-root>",
        "PSB_ROOT_TRUST_ANCHOR_FILE": "<path-to-protected-0600-root-trust-anchor.json>",
        "PSB_TRUST_BUNDLE_FILE": "<path-to-root-signed-public-trust-bundle.json>",
        "PSB_REQUIRE_OPERATIONAL_AUTHORITY": "1"
      }
    }
  }
}
```

Limits of host support: MCP cannot read private host chat histories directly; hosts submit only authorized handback or session summaries via tool calls. The MCP verifier holds **public keys only** (zero private signing keys or launcher-provided actor identity env vars). Promotion (`second_brain_memory_promote`), transaction-scoped recovery (`second_brain_memory_recover`), canonical recall (`second_brain_memory_recall` with `rebuild_from_git`), and authoritative fresh-session reconstruction (`second_brain_memory_reconstruct`) fail closed unless the protected Root Trust Anchor (`PSB_ROOT_TRUST_ANCHOR_FILE`, owner-only mode on POSIX) and Root-signed public trust bundle (`PSB_TRUST_BUNDLE_FILE`) verify anchored Root fingerprints, minimum policy epoch, Ed25519 issuer/reviewer/attester separation, complete Git metadata custody, terminal lineage checkpoints, and non-protected branch state. Operational activation remains on HOLD until Technical Authority provisions external out-of-band Ed25519 keys.

## ChatGPT integration boundary

ChatGPT connects to remote MCP servers rather than a raw local endpoint. For supported OpenAI products, a private/local deployment can be exposed through Secure MCP Tunnel instead of publishing this server directly to the public Internet.

The server is transport-compatible infrastructure; ChatGPT plan/workspace eligibility is a separate product constraint and should not be confused with harness correctness.

## Current verification status

Source is on the isolated harness runtime branch. Do not call the MCP adapter proven until dependencies install, syntax checks run, the MCP Inspector can list/call the tools, lifecycle adversarial tests execute, and a real target repository is driven through the full state machine.

## Issue-backed handback capture (Issue #42, initial candidate)

Set `PSB_MEMORY_ALLOWED_REPOSITORIES` to a comma-separated exact repository allowlist (e.g. `Owner/Project`); empty means deny. After posting a worker handback to an issue, call `second_brain_handback_capture` with the repository, issue and comment IDs as strings, the comment's UTC update timestamp (seconds), the exact candidate SHA, and 1–16 bounded DECISION/FAILURE/SUPERSESSION/NEXT_ACTION records. Never submit credentials or sensitive raw logs. The tool stores review-only JSON under the session state directory's `handback-candidates` subdirectory. Repeat capture is idempotent for identical source revision and payload; conflicting payloads for that revision fail. Edited comments are separate candidates. All claims and pointers are reported/unverified; the tool does not fetch GitHub, verify source authority, publish to Git, change doctrine, or inject pending memory into bootstrap. The operator must verify against GitHub/Git/runtime before authorizing canonical repository memory promotion. Capture failures must be surfaced in handback. Existing workers are not yet wired to call this tool automatically; promotion, retrieval and end-to-end activation remain open under #42.

Focused fixture tests: `node --test second-brain/tools/harness/test/handback-memory.mjs` from the Forge repository root. Full MCP transport proof is separate.
