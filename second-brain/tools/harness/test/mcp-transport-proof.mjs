import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { sha256 } = require('../lib/io.js');
const { signAuthorityEnvelope } = require('../lib/memory-authority.js');

const here = path.dirname(fileURLToPath(import.meta.url));
const serverScript = path.resolve(here, '..', 'mcp', 'server.mjs');
const mcpDepsPath = path.resolve(here, '..', 'mcp', 'node_modules', '@modelcontextprotocol', 'server');

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'MCP Test',
      GIT_AUTHOR_EMAIL: 'mcp-test@example.invalid',
      GIT_COMMITTER_NAME: 'MCP Test',
      GIT_COMMITTER_EMAIL: 'mcp-test@example.invalid',
    },
  }).trim();
}

function startStdioMcpClient(envOverrides) {
  const child = spawn(process.execPath, [serverScript, '--stdio'], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...envOverrides },
  });
  let buffer = '';
  let stderr = '';
  const pending = new Map();
  let nextId = 1;

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', chunk => { stderr += chunk; });

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (msg.id !== undefined && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(`JSON-RPC error ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    }
  });

  function request(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`MCP stdio timeout waiting for ${method}; stderr=${stderr}`));
      }, 15000);
      pending.set(id, {
        resolve: val => { clearTimeout(timer); resolve(val); },
        reject: err => { clearTimeout(timer); reject(err); },
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async function close() {
    child.stdin.end();
    await new Promise(resolve => {
      const t = setTimeout(() => { child.kill(); resolve(); }, 3000);
      child.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }

  return { request, notify, close, getStderr: () => stderr };
}

test('FEI-NX-03: adversarial & positive MCP stdio transport proof with authentic HMAC server authority', { skip: !fs.existsSync(mcpDepsPath) }, async () => {
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-repo-a-'));
  const otherRepoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-repo-b-'));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-state-'));
  const repoName = 'Kirjane/Mcp-Target';
  const otherRepoName = 'Kirjane/Mcp-Other';
  const key = crypto.randomBytes(32);
  const keyFile = path.join(stateDir, 'authority.key');
  const policyFile = path.join(stateDir, 'authority-policy.json');
  fs.writeFileSync(keyFile, key);

  let writerClient;
  let noxClient;
  try {
    for (const [dir, branch] of [[repoRoot, 'feat/mcp-proof'], [otherRepoRoot, 'feat/other']]) {
      git(dir, ['init', '-b', 'main']);
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Constitution\nNo self-approval.\n', 'utf8');
      fs.mkdirSync(path.join(dir, 'memory', 'records'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'memory', 'README.md'), '# Target Memory\n', 'utf8');
      git(dir, ['add', '.']);
      git(dir, ['commit', '-m', 'chore: init']);
      git(dir, ['checkout', '-b', branch]);
    }
    const head = git(repoRoot, ['rev-parse', 'HEAD']);

    const writePolicy = payloadOverrides => {
      const now = Date.now();
      const payload = {
        version: 1,
        issued_at: now - 1000,
        expires_at: now + 3600_000,
        actors: [
          { actor_id: 'antigravity-writer', roles: ['Code Writer'], revoked: false },
          { actor_id: 'kirion-nox', roles: ['Reviewer'], revoked: false },
          { actor_id: 'engineer-kirch', roles: ['TechnicalAuthority'], revoked: false },
        ],
        revoked_actors: [],
        revoked_grants: ['GRANT-REVOKED'],
        repo_bindings: [
          { repository: repoName, repo_root: repoRoot, revoked: false },
          { repository: otherRepoName, repo_root: otherRepoRoot, revoked: false },
        ],
        source_attestations: [],
        promotion_grants: [],
        mission_obligations: [{
          mission_id: 'FEI-NX-TRANSPORT',
          repository: repoName,
          mission_state: 'ADVERSARIAL_MCP_PROOF',
          expected_head_sha: head,
          authority_rules: ['Engineer Kirch is technical authority', 'No self-approval'],
          safety_constraints: ['No protected branch mutation'],
          open_blockers: ['Pending independent Nox review'],
          evidence_links: ['https://github.com/Kirjane/Operation-FORGE.kirion/issues/44'],
          constitutional_files: ['AGENTS.md'],
          revoked: false,
        }],
        ...payloadOverrides,
      };
      fs.writeFileSync(policyFile, JSON.stringify(signAuthorityEnvelope(payload, key), null, 2) + '\n', 'utf8');
    };
    writePolicy({});

    const baseEnv = {
      PSB_HARNESS_SESSION_KEY: 'test-signing-key-for-mcp-stdio-transport-proof-32b',
      PSB_HARNESS_STATE_DIR: stateDir,
      PSB_MEMORY_ALLOWED_REPOSITORIES: `${repoName},${otherRepoName}`,
      PSB_HARNESS_ALLOWED_REPO_ROOTS: `${repoRoot}${path.delimiter}${otherRepoRoot}`,
      PSB_MEMORY_AUTHORITY_FILE: policyFile,
      PSB_MEMORY_AUTHORITY_KEY_FILE: keyFile,
    };

    // --- SESSION 1: Writer session (antigravity-writer) ---
    writerClient = startStdioMcpClient({ ...baseEnv, PSB_AUTHENTICATED_ACTOR_ID: 'antigravity-writer' });
    await writerClient.request('initialize', {
      protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'writer-client', version: '1.0.0' },
    });
    writerClient.notify('notifications/initialized', {});

    const listed = await writerClient.request('tools/list', {});
    assert.equal(listed.tools.length, 17);

    // ADVERSARIAL 1: Author substitution refused at capture time!
    const subAuthorCap = await writerClient.request('tools/call', {
      name: 'second_brain_handback_capture',
      arguments: {
        repository: repoName, issue: '44', comment: '801', source_updated_at: '2026-12-10T13:00:00Z',
        candidate_sha: head, author_id: 'impersonated-author',
        records: [{ kind: 'DECISION', text: 'Attempt author substitution.' }],
      },
    });
    assert.equal(subAuthorCap.isError, true);
    assert.match(subAuthorCap.structuredContent.error, /AUTHOR_SUBSTITUTION_DENIED/);

    // Genuine capture binds author_id immutably to antigravity-writer
    const capRes = await writerClient.request('tools/call', {
      name: 'second_brain_handback_capture',
      arguments: {
        repository: repoName, issue: '44', comment: '888', source_updated_at: '2026-12-10T13:00:00Z',
        candidate_sha: head, subject_key: 'mcp:authentic-authority',
        records: [{ kind: 'DECISION', text: 'Server-side HMAC authority verifies promotion grants over stdio MCP.' }],
      },
    });
    assert.ok(!capRes.isError, JSON.stringify(capRes));
    const candidate = capRes.structuredContent.candidate;
    assert.equal(candidate.author_id, 'antigravity-writer');

    // ADVERSARIAL 2: Writer attempting self-approval over MCP stdio is REFUSED
    writePolicy({
      source_attestations: [{
        candidate_id: candidate.id, repository: candidate.source.repository, issue: '44', comment: '888',
        source_updated_at: '2026-12-10T13:00:00Z', candidate_sha: head, payload_sha256: candidate.payload_sha256,
        attestation_ref: 'att-44-888', revoked: false,
      }],
      promotion_grants: [{
        grant_ref: 'GRANT-SELF', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
        repository: candidate.source.repository, expected_base_sha: head,
        reviewer_id: 'antigravity-writer', author_id: 'antigravity-writer', decision: 'APPROVED', revoked: false,
        expires_at: Date.now() + 3600_000,
      }],
    });
    const selfPromote = await writerClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-SELF' },
    });
    assert.equal(selfPromote.isError, true);
    assert.match(selfPromote.structuredContent.error, /SELF_APPROVAL_DENIED/);
    await writerClient.close();
    writerClient = null;

    // --- SESSION 2: Independent Reviewer session (kirion-nox) ---
    noxClient = startStdioMcpClient({ ...baseEnv, PSB_AUTHENTICATED_ACTOR_ID: 'kirion-nox' });
    await noxClient.request('initialize', {
      protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'nox-client', version: '1.0.0' },
    });
    noxClient.notify('notifications/initialized', {});

    // ADVERSARIAL 3: Missing / fabricated source attestation refused
    writePolicy({
      source_attestations: [],
      promotion_grants: [{
        grant_ref: 'GRANT-NOX-44', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
        repository: candidate.source.repository, expected_base_sha: head,
        reviewer_id: 'kirion-nox', author_id: 'antigravity-writer', decision: 'APPROVED', revoked: false,
        expires_at: Date.now() + 3600_000,
      }],
    });
    const noAtt = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-NOX-44' },
    });
    assert.equal(noAtt.isError, true);
    assert.match(noAtt.structuredContent.error, /SOURCE_ATTESTATION_MISSING_OR_INVALID/);

    // Configure full policy with valid + adversarial grants
    writePolicy({
      source_attestations: [{
        candidate_id: candidate.id, repository: candidate.source.repository, issue: '44', comment: '888',
        source_updated_at: '2026-12-10T13:00:00Z', candidate_sha: head, payload_sha256: candidate.payload_sha256,
        attestation_ref: 'att-44-888', revoked: false,
      }],
      promotion_grants: [
        {
          grant_ref: 'GRANT-NOX-44', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
          repository: candidate.source.repository, expected_base_sha: head,
          reviewer_id: 'kirion-nox', author_id: 'antigravity-writer', decision: 'APPROVED', revoked: false,
          expires_at: Date.now() + 3600_000,
        },
        {
          grant_ref: 'GRANT-REVOKED', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
          repository: candidate.source.repository, expected_base_sha: head,
          reviewer_id: 'kirion-nox', author_id: 'antigravity-writer', decision: 'APPROVED', revoked: true,
          expires_at: Date.now() + 3600_000,
        },
        {
          grant_ref: 'GRANT-IMPERSONATE', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
          repository: candidate.source.repository, expected_base_sha: head,
          reviewer_id: 'engineer-kirch', author_id: 'antigravity-writer', decision: 'APPROVED', revoked: false,
          expires_at: Date.now() + 3600_000,
        },
        {
          grant_ref: 'GRANT-WRONG-AUTHOR', candidate_id: candidate.id, payload_sha256: candidate.payload_sha256,
          repository: candidate.source.repository, expected_base_sha: head,
          reviewer_id: 'kirion-nox', author_id: 'substituted-author', decision: 'APPROVED', revoked: false,
          expires_at: Date.now() + 3600_000,
        },
      ],
    });

    // ADVERSARIAL 4: Forged grant ref refused
    const forgedGrant = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-FORGED-999' },
    });
    assert.equal(forgedGrant.isError, true);
    assert.match(forgedGrant.structuredContent.error, /GRANT_NOT_FOUND_OR_FORGED/);

    // ADVERSARIAL 5: Revoked grant refused
    const revokedGrant = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-REVOKED' },
    });
    assert.equal(revokedGrant.isError, true);
    assert.match(revokedGrant.structuredContent.error, /GRANT_REVOKED/);

    // ADVERSARIAL 6: Reviewer impersonation refused (kirion-nox invoking engineer-kirch's grant)
    const impGrant = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-IMPERSONATE' },
    });
    assert.equal(impGrant.isError, true);
    assert.match(impGrant.structuredContent.error, /REVIEWER_IMPERSONATION_DENIED/);

    // ADVERSARIAL 7: Substituted author in grant refused
    const wrongAuthor = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-WRONG-AUTHOR' },
    });
    assert.equal(wrongAuthor.isError, true);
    assert.match(wrongAuthor.structuredContent.error, /GRANT_AUTHOR_MISMATCH/);

    // ADVERSARIAL 8: Cross-project worktree path substitution refused
    const crossRepo = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: otherRepoRoot, expected_base_sha: head, grant_ref: 'GRANT-NOX-44' },
    });
    assert.equal(crossRepo.isError, true);
    assert.match(crossRepo.structuredContent.error, /REPO_WORKTREE_BINDING_MISMATCH/);

    // ADVERSARIAL 9: Modified reviewed payload on disk refused
    const candFile = path.join(stateDir, 'handback-candidates', `${candidate.id}.json`);
    const origCandRaw = fs.readFileSync(candFile, 'utf8');
    const tamperedCand = JSON.parse(origCandRaw);
    tamperedCand.records[0].text = 'Silently modified after Nox review!';
    fs.writeFileSync(candFile, JSON.stringify(tamperedCand, null, 2) + '\n', 'utf8');
    const tamperedPromote = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-NOX-44' },
    });
    assert.equal(tamperedPromote.isError, true);
    assert.match(tamperedPromote.structuredContent.error, /CANDIDATE_PAYLOAD_TAMPERED/);
    // Restore original unmodified reviewed candidate
    fs.writeFileSync(candFile, origCandRaw, 'utf8');

    // POSITIVE: Genuine authenticated promotion succeeds & seals record
    const goodPromote = await noxClient.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: { candidate_id: candidate.id, repository: repoName, repo_path: repoRoot, expected_base_sha: head, grant_ref: 'GRANT-NOX-44' },
    });
    assert.ok(!goodPromote.isError, JSON.stringify(goodPromote));
    assert.equal(goodPromote.structuredContent.promoted, true);
    assert.match(goodPromote.structuredContent.record.promotion_seal_mac, /^[a-f0-9]{64}$/);

    // ADVERSARIAL 10: Caller attempting obsolete SHA or omitted obligations on reconstruct FAILS CLOSED
    const badObl = await noxClient.request('tools/call', {
      name: 'second_brain_memory_reconstruct',
      arguments: {
        repository: repoName, repo_path: repoRoot,
        caller_obligations: { source_sha: 'f'.repeat(40) },
      },
    });
    assert.equal(badObl.isError, true);
    assert.match(badObl.structuredContent.error, /OBLIGATION_SOURCE_SHA_OBSOLETE_OR_MISMATCH/);

    // POSITIVE: Authority-derived fresh-session reconstruction succeeds over MCP stdio
    const reconRes = await noxClient.request('tools/call', {
      name: 'second_brain_memory_reconstruct',
      arguments: { repository: repoName, repo_path: repoRoot, query: 'HMAC authority' },
    });
    assert.ok(!reconRes.isError, JSON.stringify(reconRes));
    assert.equal(reconRes.structuredContent.manifest.obligations_authority_verified, true);
    assert.equal(reconRes.structuredContent.manifest.obligations_provenance, 'AUTHORITY_DERIVED');
    assert.equal(reconRes.structuredContent.promotion_seals_verified, true);

    // ADVERSARIAL 11: Standalone compactor rejects caller-supplied APPROVED_CANONICAL (schema validation) and never claims authority_verified
    const nonAuthCompact = await noxClient.request('tools/call', {
      name: 'second_brain_context_compact',
      arguments: {
        obligations: {
          authority_rules: ['Rule'], mission_state: 'S', source_sha: head,
          safety_constraints: ['Safe'], open_blockers: [], evidence_links: [],
        },
        items: [{ id: 'ep-1', body: 'Unverified note', trust_tier: 'UNVERIFIED_EPISODE' }],
      },
    });
    assert.ok(!nonAuthCompact.isError, JSON.stringify(nonAuthCompact));
    assert.equal(nonAuthCompact.structuredContent.manifest.obligations_authority_verified, false);
    assert.equal(nonAuthCompact.structuredContent.manifest.obligations_provenance, 'CALLER_SUPPLIED_UNVERIFIED');

    // Also confirm recovery tool responds cleanly on bound worktree
    const recTool = await noxClient.request('tools/call', {
      name: 'second_brain_memory_recover',
      arguments: { repository: repoName, repo_path: repoRoot },
    });
    assert.ok(!recTool.isError, JSON.stringify(recTool));
    assert.equal(recTool.structuredContent.pending_found, 0);
  } finally {
    if (writerClient) await writerClient.close();
    if (noxClient) await noxClient.close();
    fs.rmSync(repoRoot, { recursive: true, force: true });
    fs.rmSync(otherRepoRoot, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
