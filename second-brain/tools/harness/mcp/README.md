# Project Second Brain — Cognition Harness MCP (`v1.0.1`)

Read-only stdio MCP adapter exposing the **7 Git-only cognition harness tools** from `second-brain/tools/harness/`.

This server has zero Obsidian runtime dependency, zero Notion dependency, and zero write authority (`authority_granted: false`). Every tool is read-only and idempotent; repository mutations, PRs, and `.forge/*.md` updates remain governed exclusively by KIRION Forge (`AGENTS.md`, `SYSTEM_BOUNDARY.md`).

## Security & Repo Allowlist

If tasks pass `repository.path` or `repo_path`, optionally restrict accessible local repositories with the platform path delimiter:

```text
PSB_HARNESS_ALLOWED_REPO_ROOTS=<allowed-root-1><delimiter><allowed-root-2>
```

When set, any repository path outside those canonicalized roots is rejected before Git inspection.

## Install & Run (Stdio)

From this directory (`second-brain/tools/harness/mcp`):

```bash
npm ci --ignore-scripts --no-audit --no-fund
node server.mjs --stdio
```

Stdio MCP protocol traffic owns `stdout`; diagnostics go to `stderr`.

## Exposed Tools (Exact 7 Tools)

1. `second_brain_doctor` — Verify Git-only cognition harness configuration, lanes, gates, and runtime provenance.
2. `second_brain_intake` — Normalize raw intent, classify task, evaluate graduated PIO consequence floors & `COG-01` safety invariants, and return deterministic profile/skill/lane routing.
3. `second_brain_bootstrap` — Compile bounded (`16–32 KB`) omission-aware routed context pack, exact source hashes, risk floors, and gates (with FCI-M01 explicit `WARNING: NOT LOADED` / `REQUIRED CONTEXT NOT LOADED` plain-text disclosure).
4. `second_brain_evaluate` — Evaluate `E0`–`E7` evidence claims against applicable lifecycle gates (forwarding `through_stage` to routing).
5. `second_brain_scan` — Scan untrusted ingress (issue comments, handbacks, logs) for invisible Unicode smuggling, prompt injection, and shared `security/secret-patterns.json` secrets.
6. `second_brain_context_compact` — Deterministically compact engineering context to `<=32 KB` while locking exact SHA, authority rules, consequence floors, and open blockers.
7. `second_brain_memory_recall` — Strictly ephemeral, read-only BM25 search over target repo Git-tracked `.forge/` files with mechanical Git `anchored_sha`/`anchored_paths` `VERIFIED -> STALE` decay (hard-excludes `examples/empirical/` by default).

## Zero-Dependency CLI Parity

Every core cognition operation — plus stateless `.forge/LESSONS.md` handback formatting — is also available without installing MCP packages via:

```bash
node second-brain/tools/harness/cli.js <doctor|intake|bootstrap|evaluate|scan|compact|recall|handback> [options]
```

## Verification

- Automated smoke suite: `node --test second-brain/tools/harness/test/mcp-smoke.mjs` (runs live 7-tool stdio handshake & tool calls with zero skips under `python tools/entity_check.py --ci`).
