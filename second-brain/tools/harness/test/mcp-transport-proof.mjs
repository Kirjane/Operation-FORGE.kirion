import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { sha256 } = require('../lib/io.js');
const {
  generateEd25519KeyPair,
  signPayloadEd25519,
  signTrustBundle,
  statPathCustody,
} = require('../lib/memory-authority.js');
const {
  GENESIS_LINEAGE_SHA256,
  computeCanonicalRecordId,
  computeCanonicalRecordBodySha256,
  gitExec,
} = require('../lib/memory-lifecycle.js');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(HERE, '..', 'mcp', 'server.mjs');
const MCP_NODE_MODULES = path.resolve(HERE, '..', 'mcp', 'node_modules', '@modelcontextprotocol', 'server');

function git(cwd, args) {
  return execFileSync('git', ['--no-replace-objects', ...args], {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
      GIT_AUTHOR_NAME: 'Forge MCP Proof',
      GIT_AUTHOR_EMAIL: 'forge-mcp@local.invalid',
      GIT_COMMITTER_NAME: 'Forge MCP Proof',
      GIT_COMMITTER_EMAIL: 'forge-mcp@local.invalid',
    },
  }).trim();
}

class StdioMcpClient {
  constructor(serverScript, env) {
    this.proc = spawn(process.execPath, [serverScript, '--stdio'], {
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.nextId = 1;
    this.pending = new Map();
    this.stderrLines = [];
    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.rl.on('line', line => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`RPC_ERROR ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
    this.proc.stderr.on('data', d => {
      this.stderrLines.push(d.toString('utf8'));
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP_TIMEOUT waiting for ${method}; stderr=${this.stderrLines.join('')}`));
      }, 15_000);
      this.pending.set(id, {
        resolve: val => { clearTimeout(timer); resolve(val); },
        reject: err => { clearTimeout(timer); reject(err); },
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  notify(method, params = {}) {
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async initialize() {
    const res = await this.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'forge-adversarial-transport-proof', version: '2.0.0' },
    });
    this.notify('notifications/initialized');
    return res;
  }

  callTool(name, args) {
    return this.request('tools/call', { name, arguments: args });
  }

  async close() {
    this.rl.close();
    this.proc.stdin.end();
    await new Promise(resolve => {
      const t = setTimeout(() => {
        this.proc.kill('SIGKILL');
        resolve();
      }, 3000);
      this.proc.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }
}

test('FEI-NX-03: live MCP stdio adversarial & positive transport proof (public-key Ed25519 verifier only)', async t => {
  if (!fs.existsSync(MCP_NODE_MODULES)) {
    t.skip('MCP node_modules not installed; run inside Linux qualification or after npm install');
    return;
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-v2-'));
  let client = null;
  try {
    const stateDir = path.join(tmp, 'state');
    const repoDir = path.join(tmp, 'repo');
    const otherRepoDir = path.join(tmp, 'other-repo');
    fs.mkdirSync(path.join(repoDir, 'memory', 'records'), { recursive: true });
    fs.mkdirSync(path.join(otherRepoDir, 'memory', 'records'), { recursive: true });

    for (const dir of [repoDir, otherRepoDir]) {
      git(dir, ['init', '-b', 'main']);
      fs.writeFileSync(
        path.join(dir, 'AGENTS.md'),
        '# Forge Rules\n- RULE-MCP-1: Never bypass Ed25519 verifier.\n',
        'utf8'
      );
      fs.writeFileSync(path.join(dir, 'memory', 'records', '.gitkeep'), '', 'utf8');
      git(dir, ['add', '.']);
      git(dir, ['commit', '-m', 'chore: init']);
      git(dir, ['checkout', '-b', 'feat/mcp-v2']);
    }
    const realRepo = fs.realpathSync(repoDir);
    const realOther = fs.realpathSync(otherRepoDir);
    const baseSha = git(realRepo, ['rev-parse', 'HEAD']);
    const custody = statPathCustody(realRepo);
    const gitCustody = statPathCustody(path.join(realRepo, '.git'));

    // Generate fixture Ed25519 keys — NONE of the private keys are passed to the MCP server!
    const rootKp = generateEd25519KeyPair();
    const issuerKp = generateEd25519KeyPair();
    const reviewerKp = generateEd25519KeyPair();
    const attesterKp = generateEd25519KeyPair();
    const agentKp = generateEd25519KeyPair();
    const rogueKp = generateEd25519KeyPair();

    const agentsBlobSha = git(realRepo, ['rev-parse', `${baseSha}:AGENTS.md`]);
    const agentsRaw = gitExec(realRepo, ['cat-file', 'blob', agentsBlobSha]).rawStdout.replace(/\r\n/g, '\n');

    const now = Date.now();
    const missionPayload = {
      version: 2,
      mission_id: 'MISSION-MCP-V2',
      repository: 'kirjane/operation-forge.kirion',
      expected_head_sha: baseSha,
      issuer_id: 'engineer-kirch',
      issuer_key_id: 'key-issuer-1',
      policy_epoch: 3,
      issued_at: now - 5_000,
      expires_at: now + 3_600_000,
      mission_state: 'MCP_TRANSPORT_QUALIFICATION',
      authority_rules: ['Ed25519 public-key verification required'],
      safety_constraints: ['Zero private keys in MCP server process'],
      open_blockers: ['Kirion-Nox independent qualification pending'],
      acceptance_obligations: ['Demonstrate adversarial MCP transport rejections'],
      evidence_links: ['https://github.com/Kirjane/Operation-FORGE.kirion/issues/44'],
      constitutional_sources: [{
        path: 'AGENTS.md',
        expected_blob_sha: agentsBlobSha,
        expected_sha256: sha256(agentsRaw),
        required_rules: ['RULE-MCP-1: Never bypass Ed25519 verifier.'],
      }],
    };
    const missionEnvelope = {
      payload: missionPayload,
      issuer_signature: signPayloadEd25519(missionPayload, issuerKp.privateKey),
    };

    const trustBundlePath = path.join(tmp, 'trust-bundle.json');
    const trustBundlePayload = {
      version: 2,
      trust_mode: 'FIXTURE_TEST_KEYRING',
      policy_epoch: 3,
      issued_at: now - 5_000,
      expires_at: now + 3_600_000,
      revoked_grants: ['GRANT-REVOKED-1'],
      revoked_keys: [],
      revoked_actors: [],
      revoked_nonces: [],
      keys: [
        { key_id: 'key-issuer-1', actor_id: 'engineer-kirch', roles: ['AuthorityIssuer'], public_key_hex: issuerKp.publicKeyHex },
        { key_id: 'key-reviewer-1', actor_id: 'kirion-nox', roles: ['Reviewer'], public_key_hex: reviewerKp.publicKeyHex },
        { key_id: 'key-attester-1', actor_id: 'forge-github-attester', roles: ['SourceAttester'], public_key_hex: attesterKp.publicKeyHex },
        { key_id: 'key-agent-1', actor_id: 'antigravity-executor', roles: ['CodeWriter'], public_key_hex: agentKp.publicKeyHex },
        { key_id: 'key-agent-rev', actor_id: 'antigravity-executor', roles: ['Reviewer'], public_key_hex: agentKp.publicKeyHex },
      ],
      repo_bindings: [{
        repository: 'kirjane/operation-forge.kirion',
        repo_root: realRepo,
        expected_dev: custody.dev,
        expected_ino: custody.ino,
        expected_git_dir_ino: gitCustody.ino,
      }],
      mission_records: [missionEnvelope],
    };
    fs.writeFileSync(
      trustBundlePath,
      JSON.stringify(signTrustBundle(trustBundlePayload, rootKp.privateKey), null, 2) + '\n',
      'utf8'
    );

    // Start live MCP server over stdio with PUBLIC KEY + TRUST BUNDLE ONLY (zero private keys, zero PSB_AUTHENTICATED_ACTOR_ID!)
    client = new StdioMcpClient(MCP_SERVER_PATH, {
      PSB_HARNESS_SESSION_KEY: crypto.randomBytes(32).toString('hex'),
      PSB_HARNESS_STATE_DIR: stateDir,
      PSB_MEMORY_ALLOWED_REPOSITORIES: 'Kirjane/Operation-FORGE.kirion',
      PSB_HARNESS_ALLOWED_REPO_ROOTS: tmp,
      PSB_TRUST_BUNDLE_FILE: trustBundlePath,
      PSB_TRUST_ROOT_PUBKEY_HEX: rootKp.publicKeyHex,
    });
    await client.initialize();

    const listed = await client.request('tools/list');
    const toolNames = new Set(listed.tools.map(x => x.name));
    for (const reqTool of [
      'second_brain_handback_capture',
      'second_brain_memory_recall',
      'second_brain_memory_reconstruct',
      'second_brain_memory_promote',
      'second_brain_memory_recover',
      'second_brain_experience_distill',
      'second_brain_skill_propose',
      'second_brain_context_compact',
    ]) {
      assert.ok(toolNames.has(reqTool), `Missing registered MCP tool: ${reqTool}`);
    }

    // 1. Capture candidate with Ed25519 agent capture signature over live stdio
    const captureSigPayload = {
      author_id: 'antigravity-executor',
      author_key_id: 'key-agent-1',
      repository: 'kirjane/operation-forge.kirion',
      issue: '44',
      comment: '5001',
      candidate_sha: baseSha,
    };
    const capRes = await client.callTool('second_brain_handback_capture', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v2-proof',
      author_signature_envelope: {
        payload: captureSigPayload,
        author_signature: signPayloadEd25519(captureSigPayload, agentKp.privateKey),
      },
      records: [{ kind: 'DECISION', text: 'Live MCP stdio V2 Ed25519 promotion record.' }],
    });
    assert.notEqual(capRes.isError, true);
    const candidate = capRes.structuredContent.candidate;
    assert.equal(candidate.author_id, 'antigravity-executor');
    assert.equal(candidate.author_key_id, 'key-agent-1');

    // Helper to build grant + attestation envelopes
    const promotedRecords = candidate.records.map(r => ({ kind: r.kind, text: r.text, certainty: 'APPROVED_CANONICAL' }));
    const recordId = computeCanonicalRecordId({
      repository: 'kirjane/operation-forge.kirion',
      subjectKey: 'forge:mcp-v2-proof',
      source: candidate.source,
      candidateSha: baseSha,
      records: promotedRecords,
    });
    const recordBodySha256 = computeCanonicalRecordBodySha256({
      id: recordId,
      repository: 'kirjane/operation-forge.kirion',
      subject_key: 'forge:mcp-v2-proof',
      candidate_sha: baseSha,
      candidate_payload_sha256: candidate.payload_sha256,
      supersedes_id: null,
      supersedes_record_sha256: null,
      prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
      records: promotedRecords,
    });

    function mkEnvelopes(overrides = {}) {
      const attPayload = {
        candidate_id: candidate.id,
        repository: 'kirjane/operation-forge.kirion',
        issue: candidate.source.issue,
        comment: candidate.source.comment,
        source_updated_at: candidate.source.updated_at,
        candidate_sha: baseSha,
        payload_sha256: candidate.payload_sha256,
        attester_key_id: 'key-attester-1',
        nonce: `att-${crypto.randomUUID().replace(/-/g, '')}`,
        issued_at: now - 1_000,
        expires_at: now + 3_600_000,
        ...(overrides.attPayload || {}),
      };
      const grantPayload = {
        version: 2,
        effect: 'PROMOTE_MEMORY',
        decision: 'APPROVED',
        grant_ref: overrides.grantRef || `GRANT-MCP-${crypto.randomUUID().slice(0, 8)}`,
        nonce: overrides.nonce || `nonce-${crypto.randomUUID().replace(/-/g, '')}`,
        policy_epoch: overrides.policyEpoch ?? 3,
        issued_at: now - 1_000,
        expires_at: now + 3_600_000,
        approved_at: new Date(now).toISOString(),
        issuer_id: 'engineer-kirch',
        issuer_key_id: 'key-issuer-1',
        reviewer_id: overrides.reviewerId || 'kirion-nox',
        reviewer_key_id: overrides.reviewerKeyId || 'key-reviewer-1',
        author_id: overrides.authorId || 'antigravity-executor',
        repository: 'kirjane/operation-forge.kirion',
        candidate_id: candidate.id,
        candidate_sha: baseSha,
        payload_sha256: overrides.payloadSha256 || candidate.payload_sha256,
        candidate_payload_sha256: overrides.payloadSha256 || candidate.payload_sha256,
        expected_base_sha: baseSha,
        target_subdir: 'memory',
        prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
        record_id: recordId,
        record_body_sha256: recordBodySha256,
      };
      return {
        attestation_envelope: {
          payload: attPayload,
          attester_signature: signPayloadEd25519(attPayload, overrides.attKey || attesterKp.privateKey),
        },
        grant_envelope: {
          payload: grantPayload,
          issuer_signature: signPayloadEd25519(grantPayload, overrides.issuerKey || issuerKp.privateKey),
          reviewer_signature: signPayloadEd25519(grantPayload, overrides.reviewerKey || reviewerKp.privateKey),
        },
      };
    }

    // 2. Adversarial MCP transport rejections:
    // 2a. Forged issuer signature
    const badIssuer = mkEnvelopes({ issuerKey: rogueKp.privateKey });
    const resBadIssuer = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...badIssuer,
    });
    assert.equal(resBadIssuer.isError, true);
    assert.match(resBadIssuer.structuredContent.error, /GRANT_ISSUER_SIGNATURE_INVALID/);

    // 2b. Forged attestation signature
    const badAtt = mkEnvelopes({ attKey: rogueKp.privateKey });
    const resBadAtt = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...badAtt,
    });
    assert.equal(resBadAtt.isError, true);
    assert.match(resBadAtt.structuredContent.error, /SOURCE_ATTESTATION_SIGNATURE_INVALID/);

    // 2c. Self-approval refused over MCP
    const selfApp = mkEnvelopes({
      reviewerId: 'antigravity-executor',
      reviewerKeyId: 'key-agent-rev',
      reviewerKey: agentKp.privateKey,
    });
    const resSelf = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...selfApp,
    });
    assert.equal(resSelf.isError, true);
    assert.match(resSelf.structuredContent.error, /SELF_APPROVAL_DENIED/);

    // 2d. Revoked grant refused over MCP
    const revoked = mkEnvelopes({ grantRef: 'GRANT-REVOKED-1' });
    const resRev = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...revoked,
    });
    assert.equal(resRev.isError, true);
    assert.match(resRev.structuredContent.error, /GRANT_REVOKED/);

    // 2e. Stale policy_epoch refused over MCP
    const staleEpoch = mkEnvelopes({ policyEpoch: 2 });
    const resStale = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...staleEpoch,
    });
    assert.equal(resStale.isError, true);
    assert.match(resStale.structuredContent.error, /GRANT_STALE_POLICY_EPOCH/);

    // 2f. Cross-repo worktree substitution refused over MCP
    const validForCross = mkEnvelopes();
    const resCross = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realOther,
      expected_base_sha: baseSha,
      ...validForCross,
    });
    assert.equal(resCross.isError, true);
    assert.match(resCross.structuredContent.error, /REPO_WORKTREE_BINDING_MISMATCH/);

    // 2g. Unauthorized recovery refused over MCP
    const rogueRecPayload = {
      version: 2,
      effect: 'RECOVER_PROMOTION',
      grant_ref: 'REC-ROGUE-1',
      nonce: `rec-${crypto.randomUUID().replace(/-/g, '')}`,
      policy_epoch: 3,
      issued_at: now - 1_000,
      expires_at: now + 3_600_000,
      issuer_id: 'engineer-kirch',
      issuer_key_id: 'key-issuer-1',
      reviewer_id: 'engineer-kirch',
      reviewer_key_id: 'key-issuer-1',
      repository: 'kirjane/operation-forge.kirion',
      expected_pre_sha: baseSha,
      expected_post_sha: baseSha,
      target_subdir: 'memory',
      allowed_action: 'CLEANUP_ABANDONED_LOCK',
    };
    const resRogueRec = await client.callTool('second_brain_memory_recover', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_pre_sha: baseSha,
      expected_post_sha: baseSha,
      recovery_grant_envelope: {
        payload: rogueRecPayload,
        issuer_signature: signPayloadEd25519(rogueRecPayload, rogueKp.privateKey),
        reviewer_signature: signPayloadEd25519(rogueRecPayload, rogueKp.privateKey),
      },
    });
    assert.equal(resRogueRec.isError, true);
    assert.match(resRogueRec.structuredContent.error, /GRANT_ISSUER_SIGNATURE_INVALID/);

    // 3. Valid authorized Ed25519 promotion succeeds over live stdio!
    const validPromo = mkEnvelopes();
    const resOk = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: baseSha,
      ...validPromo,
    });
    assert.notEqual(resOk.isError, true, JSON.stringify(resOk));
    assert.equal(resOk.structuredContent.promoted, true);
    const newHead = resOk.structuredContent.commit_sha;

    // 4. Replaying exact grant over live stdio is refused!
    const resReplay = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id,
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      expected_base_sha: newHead,
      ...validPromo,
    });
    assert.equal(resReplay.isError, true);
    assert.match(resReplay.structuredContent.error, /GRANT_BASE_SHA_MISMATCH|GRANT_REPLAY_DETECTED/);

    // 5. Recall rebuilds strictly from verified Git blobs over live stdio!
    const resRecall = await client.callTool('second_brain_memory_recall', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      rebuild_from_git: true,
      query: 'Ed25519 promotion',
    });
    assert.notEqual(resRecall.isError, true, JSON.stringify(resRecall));
    assert.equal(resRecall.structuredContent.rebuild.records_indexed, 1);
    assert.equal(resRecall.structuredContent.search.hit_count, 1);
    assert.equal(resRecall.structuredContent.search.hits[0].trust_tier, 'APPROVED_CANONICAL');

    // 6. Fresh-session reconstruction over live stdio with updated mission pinned to newHead
    const updatedMissionPayload = { ...missionPayload, expected_head_sha: newHead };
    const updatedMissionEnv = {
      payload: updatedMissionPayload,
      issuer_signature: signPayloadEd25519(updatedMissionPayload, issuerKp.privateKey),
    };
    const resReconstruct = await client.callTool('second_brain_memory_reconstruct', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      query: 'Ed25519',
      mission_envelope: updatedMissionEnv,
      max_bytes: 16384,
    });
    assert.notEqual(resReconstruct.isError, true, JSON.stringify(resReconstruct));
    assert.equal(resReconstruct.structuredContent.manifest.obligations_authority_verified, true);
    assert.match(resReconstruct.structuredContent.compacted_context, /RULE-MCP-1: Never bypass Ed25519 verifier\./);

    // 7. Budget refusal over live stdio when mandatory obligations exceed max_bytes
    const resBudgetFail = await client.callTool('second_brain_memory_reconstruct', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      query: 'Ed25519',
      mission_envelope: updatedMissionEnv,
      max_bytes: 512,
    });
    assert.equal(resBudgetFail.isError, true);
    assert.match(resBudgetFail.structuredContent.error, /MANDATORY_OBLIGATIONS_EXCEED_BUDGET/);
  } finally {
    if (client) await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
