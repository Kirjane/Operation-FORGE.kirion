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

import {
  DOMAIN_TAGS,
  generateFixtureEd25519KeyPair,
  signDomainPayloadFixture,
  writeProtectedRootAnchor,
  buildRepoBindingCustody,
  signTrustBundleFixture,
  signFreshnessReferenceFixture,
} from './_fixture-authority.mjs';

const require = createRequire(import.meta.url);
const { sha256 } = require('../lib/io.js');
const { canonicalSerialize } = require('../lib/canonical-json.js');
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
      try { msg = JSON.parse(trimmed); } catch { return; }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`RPC_ERROR ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      }
    });
    this.proc.stderr.on('data', d => { this.stderrLines.push(d.toString('utf8')); });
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
      clientInfo: { name: 'forge-adversarial-transport-proof', version: '3.0.0' },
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
      const t = setTimeout(() => { this.proc.kill('SIGKILL'); resolve(); }, 3000);
      this.proc.once('exit', () => { clearTimeout(t); resolve(); });
    });
  }
}

test('FEI-NX-03 / IV-NX-02..IV-NX-08: live MCP stdio adversarial & multi-session transport proof (protected Root Trust Anchor, zero private keys)', async t => {
  if (!fs.existsSync(MCP_NODE_MODULES)) {
    if (process.env.PSB_QUAL_STRICT_NO_SKIP === '1') {
      assert.fail('MCP_DEPENDENCIES_MISSING: PSB_QUAL_STRICT_NO_SKIP=1 refuses silent skip of Gate 7');
    }
    t.skip('MCP node_modules not installed; run inside Linux qualification or after npm ci');
    return;
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-v3-'));
  let client = null;
  try {
    const stateDir = path.join(tmp, 'state');
    const repoDir = path.join(tmp, 'repo');
    const otherRepoDir = path.join(tmp, 'other-repo');
    fs.mkdirSync(path.join(repoDir, 'memory', 'records'), { recursive: true });
    fs.mkdirSync(path.join(otherRepoDir, 'memory', 'records'), { recursive: true });

    for (const dir of [repoDir, otherRepoDir]) {
      git(dir, ['init', '-b', 'main']);
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Forge Rules\n- RULE-MCP-1: Never bypass anchored Ed25519 verifier.\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'SYSTEM_BOUNDARY.md'), '# Boundary\n- BOUNDARY-MCP-1: Zero private keys in MCP.\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'EVIDENCE_CROSSWALK.md'), '# Crosswalk\n- CROSSWALK-MCP-1: Fixture trust never equals operational authority.\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'memory', 'records', '.gitkeep'), '', 'utf8');
      git(dir, ['add', '.']);
      git(dir, ['commit', '-m', 'chore: init']);
      git(dir, ['checkout', '-b', 'feat/mcp-v3']);
    }
    const realRepo = fs.realpathSync(repoDir);
    const realOther = fs.realpathSync(otherRepoDir);
    const baseSha = git(realRepo, ['rev-parse', 'HEAD']);

    const rootKp = generateFixtureEd25519KeyPair();
    const issuerKp = generateFixtureEd25519KeyPair();
    const reviewerKp = generateFixtureEd25519KeyPair();
    const attesterKp = generateFixtureEd25519KeyPair();
    const agentKp = generateFixtureEd25519KeyPair();
    const rogueKp = generateFixtureEd25519KeyPair();

    const pinFile = (rel, rules) => {
      const blob = git(realRepo, ['rev-parse', `${baseSha}:${rel}`]);
      const raw = gitExec(realRepo, ['cat-file', 'blob', blob]).rawStdout.replace(/\r\n/g, '\n');
      return { path: rel, expected_blob_sha: blob, expected_sha256: sha256(raw), required_rules: rules };
    };

    const now = Date.now();
    const missionPayload = {
      version: 3,
      mission_id: 'MISSION-MCP-V3',
      repository: 'kirjane/operation-forge.kirion',
      expected_head_sha: baseSha,
      issuer_id: 'engineer-kirch',
      issuer_key_id: 'key-issuer-1',
      policy_epoch: 3,
      issued_at: now - 5_000,
      expires_at: now + 3_600_000,
      mission_state: 'MCP_TRANSPORT_QUALIFICATION_V3',
      constitutional_manifest_version: 1,
      authority_rules: ['Root Trust Anchor + Ed25519 public-key verification required'],
      safety_constraints: ['Zero private keys in MCP server process'],
      open_blockers: ['Kirion-Nox independent qualification pending'],
      acceptance_obligations: ['Demonstrate adversarial MCP transport rejections'],
      evidence_links: ['https://github.com/Kirjane/Operation-FORGE.kirion/issues/44'],
      constitutional_sources: [
        pinFile('AGENTS.md', ['RULE-MCP-1: Never bypass anchored Ed25519 verifier.']),
        pinFile('SYSTEM_BOUNDARY.md', ['BOUNDARY-MCP-1: Zero private keys in MCP.']),
        pinFile('EVIDENCE_CROSSWALK.md', ['CROSSWALK-MCP-1: Fixture trust never equals operational authority.']),
      ],
    };
    const missionEnvelope = {
      payload: missionPayload,
      issuer_signature: signDomainPayloadFixture(DOMAIN_TAGS.MISSION, missionPayload, issuerKp.privateKey),
    };

    const anchorPath = path.join(tmp, 'root-trust-anchor.json');
    writeProtectedRootAnchor(anchorPath, {
      version: 3,
      minimum_policy_epoch: 3,
      require_external_freshness_for_mutation: true,
      operational_root_fingerprints: [],
      fixture_root_fingerprints: [rootKp.fingerprint],
    });

    const constitutionalManifest = {
      manifest_version: 1,
      mandatory_sources: [
        { path: 'AGENTS.md', status: 'ACTIVE', mandatory_rules: [{ rule_id: 'RULE-MCP-1', text: 'RULE-MCP-1: Never bypass anchored Ed25519 verifier.' }] },
        { path: 'SYSTEM_BOUNDARY.md', status: 'ACTIVE', mandatory_rules: [{ rule_id: 'BOUNDARY-MCP-1', text: 'BOUNDARY-MCP-1: Zero private keys in MCP.' }] },
        { path: 'EVIDENCE_CROSSWALK.md', status: 'ACTIVE', mandatory_rules: [{ rule_id: 'CROSSWALK-MCP-1', text: 'CROSSWALK-MCP-1: Fixture trust never equals operational authority.' }] },
      ],
      authorized_removals: [],
    };
    const trustBundlePath = path.join(tmp, 'trust-bundle.json');
    const trustBundlePayload = {
      version: 3,
      trust_mode: 'FIXTURE_TEST_KEYRING',
      policy_epoch: 3,
      issued_at: now - 5_000,
      expires_at: now + 3_600_000,
      revoked_grants: ['GRANT-REVOKED-1'],
      revoked_keys: [],
      revoked_actors: [],
      revoked_nonces: [],
      revoked_records: [],
      keys: [
        { key_id: 'key-issuer-1', actor_id: 'engineer-kirch', roles: ['AuthorityIssuer'], public_key_hex: issuerKp.publicKeyHex },
        { key_id: 'key-reviewer-1', actor_id: 'kirion-nox', roles: ['Reviewer'], public_key_hex: reviewerKp.publicKeyHex },
        { key_id: 'key-attester-1', actor_id: 'forge-github-attester', roles: ['SourceAttester'], public_key_hex: attesterKp.publicKeyHex },
        { key_id: 'key-agent-1', actor_id: 'antigravity-executor', roles: ['CodeWriter'], public_key_hex: agentKp.publicKeyHex },
      ],
      repo_bindings: [buildRepoBindingCustody('Kirjane/Operation-FORGE.kirion', realRepo)],
      mission_records: [missionEnvelope],
      constitutional_manifests: {
        'kirjane/operation-forge.kirion': constitutionalManifest,
      },
    };
    fs.writeFileSync(
      trustBundlePath,
      JSON.stringify(signTrustBundleFixture(trustBundlePayload, rootKp), null, 2) + '\n',
      'utf8'
    );
    const freshnessRefPath = path.join(tmp, 'freshness-ref.json');
    fs.writeFileSync(
      freshnessRefPath,
      JSON.stringify(signFreshnessReferenceFixture(trustBundlePayload, rootKp, {
        lineage_floors: { 'kirjane/operation-forge.kirion': { memory: { min_seq: 0, min_head_sha256: GENESIS_LINEAGE_SHA256 } } },
        constitutional_pins: {
          'kirjane/operation-forge.kirion': {
            manifest_version: 1,
            manifest_sha256: sha256(canonicalSerialize(constitutionalManifest)),
          },
        },
      }), null, 2) + '\n',
      'utf8'
    );

    // Start live MCP server over stdio with PROTECTED ROOT ANCHOR + TRUST BUNDLE + SHORT-LIVED FRESHNESS REF ONLY (zero private keys!)
    client = new StdioMcpClient(MCP_SERVER_PATH, {
      PSB_HARNESS_SESSION_KEY: crypto.randomBytes(32).toString('hex'),
      PSB_HARNESS_STATE_DIR: stateDir,
      PSB_MEMORY_ALLOWED_REPOSITORIES: 'Kirjane/Operation-FORGE.kirion',
      PSB_HARNESS_ALLOWED_REPO_ROOTS: tmp,
      PSB_ROOT_TRUST_ANCHOR_FILE: anchorPath,
      PSB_TRUST_BUNDLE_FILE: trustBundlePath,
      PSB_FRESHNESS_REFERENCE_FILE: freshnessRefPath,
      PSB_ALLOW_FIXTURE_TRUST: '1',
    });
    await client.initialize();

    const records = [{ kind: 'DECISION', text: 'Live MCP stdio V3 anchored Ed25519 promotion record.' }];
    const captureSigPayload = {
      version: 3,
      author_id: 'antigravity-executor',
      author_key_id: 'key-agent-1',
      repository: 'kirjane/operation-forge.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v3-proof',
      supersedes_id: null,
      records_sha256: sha256(canonicalSerialize(records)),
    };
    const captureEnv = {
      payload: captureSigPayload,
      author_signature: signDomainPayloadFixture(DOMAIN_TAGS.CAPTURE, captureSigPayload, agentKp.privateKey),
    };

    // IV-NX-02 live MCP ingress counterexamples: __proto__, 1.0, 1e2, -0.0, duplicate keys MUST fail at MCP ingress!
    const badProtoRaw = await client.callTool('second_brain_handback_capture', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v3-proof',
      author_signature_envelope_json: '{"payload":{"__proto__":{"polluted":true},"version":3},"author_signature":"' + '00'.repeat(64) + '"}',
      records,
    });
    assert.equal(badProtoRaw.isError, true);
    assert.match(badProtoRaw.structuredContent.error, /CANONICAL_FORBIDDEN_KEY_DENIED/);

    for (const badNum of ['1.0', '0.0', '-0.0', '1e2']) {
      const badFloatRes = await client.callTool('second_brain_handback_capture', {
        repository: 'Kirjane/Operation-FORGE.kirion',
        issue: '44',
        comment: '5001',
        source_updated_at: '2026-12-10T12:05:01Z',
        candidate_sha: baseSha,
        subject_key: 'forge:mcp-v3-proof',
        author_signature_envelope_json: `{"payload":{"version":${badNum}},"author_signature":"${'00'.repeat(64)}"}`,
        records,
      });
      assert.equal(badFloatRes.isError, true, `expected ${badNum} to fail at live MCP ingress`);
      assert.match(badFloatRes.structuredContent.error, /CANONICAL_NON_INTEGER_LEXICAL_DENIED|CANONICAL_NEGATIVE_ZERO_DENIED/);
    }

    const badDupKey = await client.callTool('second_brain_handback_capture', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v3-proof',
      author_signature_envelope_json: `{"payload":{"version":3,"version":3},"author_signature":"${'00'.repeat(64)}"}`,
      records,
    });
    assert.equal(badDupKey.isError, true);
    assert.match(badDupKey.structuredContent.error, /STRICT_JSON_DUPLICATE_KEY/);

    // V-NX-03: Pre-parsed object parameter MUST be rejected (eliminates JSON-RPC JSON.parse normalization bypass!)
    const directProtoPayload = JSON.parse('{"__proto__":{"polluted":true},"version":3}');
    let objectParamRejected = false;
    try {
      const badObjRes = await client.callTool('second_brain_handback_capture', {
        repository: 'Kirjane/Operation-FORGE.kirion',
        issue: '44',
        comment: '5001',
        source_updated_at: '2026-12-10T12:05:01Z',
        candidate_sha: baseSha,
        subject_key: 'forge:mcp-v3-proof',
        author_signature_envelope: { payload: directProtoPayload, author_signature: '00'.repeat(64) },
        records,
      });
      if (badObjRes && badObjRes.isError) objectParamRejected = true;
    } catch (err) {
      if (/RPC_ERROR|unrecognized|invalid/i.test(String(err))) objectParamRejected = true;
    }
    assert.equal(objectParamRejected, true, 'Legacy pre-parsed author_signature_envelope object MUST be rejected at MCP ingress');

    // CR-04 adversarial over MCP: substituting records after signing capture MUST fail!
    const badCap = await client.callTool('second_brain_handback_capture', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v3-proof',
      author_signature_envelope_json: JSON.stringify(captureEnv),
      records: [{ kind: 'DECISION', text: 'TAMPERED RECORDS OVER STDIO!' }],
    });
    assert.equal(badCap.isError, true);
    assert.match(badCap.structuredContent.error, /CAPTURE_PAYLOAD_SIGNATURE_BINDING_MISMATCH/);

    // Valid full-payload-signed capture succeeds via strict raw serialized JSON envelope!
    const capRes = await client.callTool('second_brain_handback_capture', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      issue: '44',
      comment: '5001',
      source_updated_at: '2026-12-10T12:05:01Z',
      candidate_sha: baseSha,
      subject_key: 'forge:mcp-v3-proof',
      author_signature_envelope_json: JSON.stringify(captureEnv),
      records,
    });
    assert.notEqual(capRes.isError, true, JSON.stringify(capRes));
    const candidate = capRes.structuredContent.candidate;
    assert.equal(candidate.author_authenticated, true);

    const promotedRecords = candidate.records.map(r => ({ kind: r.kind, text: r.text, certainty: 'APPROVED_CANONICAL' }));
    const recordId = computeCanonicalRecordId({
      repository: 'kirjane/operation-forge.kirion',
      subjectKey: 'forge:mcp-v3-proof',
      source: candidate.source,
      candidateSha: baseSha,
      records: promotedRecords,
    });
    const recordBodySha256 = computeCanonicalRecordBodySha256({
      id: recordId,
      repository: 'kirjane/operation-forge.kirion',
      target_subdir: 'memory',
      subject_key: 'forge:mcp-v3-proof',
      base_sha_at_promotion: baseSha,
      branch_at_promotion: 'feat/mcp-v3',
      candidate_sha: baseSha,
      candidate_payload_sha256: candidate.payload_sha256,
      source: candidate.source,
      supersedes_id: null,
      supersedes_record_sha256: null,
      prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
      records: promotedRecords,
    });

    function mkEnvelopes(overrides = {}) {
      const attPayload = {
        version: 3,
        candidate_id: candidate.id,
        repository: 'kirjane/operation-forge.kirion',
        issue: candidate.source.issue,
        comment: candidate.source.comment,
        source_updated_at: candidate.source.updated_at,
        candidate_sha: baseSha,
        payload_sha256: candidate.payload_sha256,
        attester_id: 'forge-github-attester',
        attester_key_id: 'key-attester-1',
        nonce: `att-${crypto.randomUUID().replace(/-/g, '')}`,
        issued_at: now - 1_000,
        expires_at: now + 3_600_000,
      };
      const grantPayload = {
        version: 3,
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
        author_id: 'antigravity-executor',
        repository: 'kirjane/operation-forge.kirion',
        candidate_id: candidate.id,
        candidate_sha: baseSha,
        payload_sha256: candidate.payload_sha256,
        candidate_payload_sha256: candidate.payload_sha256,
        expected_base_sha: baseSha,
        target_subdir: 'memory',
        prev_lineage_head_sha256: GENESIS_LINEAGE_SHA256,
        record_id: recordId,
        record_body_sha256: recordBodySha256,
      };
      return {
        attestation_envelope_json: JSON.stringify({
          payload: attPayload,
          attester_signature: signDomainPayloadFixture(DOMAIN_TAGS.ATTESTATION, attPayload, overrides.attKey || attesterKp.privateKey),
        }),
        grant_envelope_json: JSON.stringify({
          payload: grantPayload,
          issuer_signature: signDomainPayloadFixture(DOMAIN_TAGS.GRANT, grantPayload, overrides.issuerKey || issuerKp.privateKey),
          reviewer_signature: signDomainPayloadFixture(DOMAIN_TAGS.GRANT, grantPayload, overrides.reviewerKey || reviewerKp.privateKey),
        }),
      };
    }

    // V-NX-03: Pre-parsed grant_envelope object MUST be rejected at promote MCP ingress!
    let promoteObjRejected = false;
    try {
      const badObjPromote = await client.callTool('second_brain_memory_promote', {
        candidate_id: candidate.id,
        repository: 'Kirjane/Operation-FORGE.kirion',
        repo_path: realRepo,
        expected_base_sha: baseSha,
        grant_envelope: JSON.parse(mkEnvelopes().grant_envelope_json),
        attestation_envelope: JSON.parse(mkEnvelopes().attestation_envelope_json),
      });
      if (badObjPromote && badObjPromote.isError) promoteObjRejected = true;
    } catch (err) {
      if (/RPC_ERROR|unrecognized|invalid|required/i.test(String(err))) promoteObjRejected = true;
    }
    assert.equal(promoteObjRejected, true, 'Legacy pre-parsed grant_envelope object MUST be rejected at MCP ingress');

    // Adversarial rejections over live stdio:
    const resBadIssuer = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id, repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, expected_base_sha: baseSha,
      ...mkEnvelopes({ issuerKey: rogueKp.privateKey }),
    });
    assert.equal(resBadIssuer.isError, true);
    assert.match(resBadIssuer.structuredContent.error, /GRANT_ISSUER_SIGNATURE_INVALID/);

    const resBadAtt = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id, repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, expected_base_sha: baseSha,
      ...mkEnvelopes({ attKey: rogueKp.privateKey }),
    });
    assert.equal(resBadAtt.isError, true);
    assert.match(resBadAtt.structuredContent.error, /SOURCE_ATTESTATION_SIGNATURE_INVALID/);

    const resRev = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id, repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, expected_base_sha: baseSha,
      ...mkEnvelopes({ grantRef: 'GRANT-REVOKED-1' }),
    });
    assert.equal(resRev.isError, true);
    assert.match(resRev.structuredContent.error, /GRANT_REVOKED/);

    const resCross = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id, repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realOther, expected_base_sha: baseSha,
      ...mkEnvelopes(),
    });
    assert.equal(resCross.isError, true);
    assert.match(resCross.structuredContent.error, /REPO_WORKTREE_BINDING_MISMATCH/);

    // Valid promotion succeeds cleanly over live stdio
    const validPromo = mkEnvelopes();
    const resOk = await client.callTool('second_brain_memory_promote', {
      candidate_id: candidate.id, repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, expected_base_sha: baseSha,
      ...validPromo,
    });
    assert.notEqual(resOk.isError, true, JSON.stringify(resOk));
    assert.equal(resOk.structuredContent.promoted, true);
    assert.equal(resOk.structuredContent.revocation_verification_scope, 'EXTERNAL_FRESHNESS_REFERENCE_VERIFIED');
    const newHead = resOk.structuredContent.commit_sha;

    // Recall rebuilds from verified Git blobs over live stdio
    const resRecall = await client.callTool('second_brain_memory_recall', {
      repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, rebuild_from_git: true, query: 'anchored Ed25519',
    });
    assert.notEqual(resRecall.isError, true, JSON.stringify(resRecall));
    assert.equal(resRecall.structuredContent.search.hit_count, 1);

    // D-05: Consistent access-control enforcement across ALL MCP interfaces!
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-outside-'));
    try {
      const resOutsideRecall = await client.callTool('second_brain_memory_recall', {
        repository: 'Kirjane/Operation-FORGE.kirion', repo_path: outsideDir, rebuild_from_git: true, query: 'anchored',
      });
      assert.equal(resOutsideRecall.isError, true);
      assert.match(resOutsideRecall.structuredContent.error, /outside PSB_HARNESS_ALLOWED_REPO_ROOTS/);

      const resOutsideReconstruct = await client.callTool('second_brain_memory_reconstruct', {
        repository: 'Kirjane/Operation-FORGE.kirion', repo_path: outsideDir, query: 'anchored',
      });
      assert.equal(resOutsideReconstruct.isError, true);
      assert.match(resOutsideReconstruct.structuredContent.error, /outside PSB_HARNESS_ALLOWED_REPO_ROOTS/);

      const resDisallowedDistill = await client.callTool('second_brain_experience_distill', {
        session_id: 'sess-d05',
        mission_id: 'M-D05',
        repository: 'Kirjane/Unauthorized-Repo',
        observed_sha: newHead,
        author_id: 'antigravity-executor',
        observations: [],
      });
      assert.equal(resDisallowedDistill.isError, true);
      assert.match(resDisallowedDistill.structuredContent.error, /REPOSITORY_NOT_ALLOWED/);

      const resDisallowedRecover = await client.callTool('second_brain_memory_recover', {
        repository: 'Kirjane/Unauthorized-Repo',
        repo_path: realRepo,
        expected_pre_sha: baseSha,
        expected_post_sha: newHead,
        recovery_grant_envelope_json: JSON.stringify({ payload: { version: 3 } }),
      });
      assert.equal(resDisallowedRecover.isError, true);
      assert.match(resDisallowedRecover.structuredContent.error, /REPOSITORY_NOT_ALLOWED/);

      const resOutsideRecover = await client.callTool('second_brain_memory_recover', {
        repository: 'Kirjane/Operation-FORGE.kirion',
        repo_path: outsideDir,
        expected_pre_sha: baseSha,
        expected_post_sha: newHead,
        recovery_grant_envelope_json: JSON.stringify({ payload: { version: 3 } }),
      });
      assert.equal(resOutsideRecover.isError, true);
      assert.match(resOutsideRecover.structuredContent.error, /outside PSB_HARNESS_ALLOWED_REPO_ROOTS/);

      // R-02: Disallowed repository on reconstruct MUST fail closed EVEN with rebuild_index=false & include_episodic=false!
      const resDisallowedReconstruct = await client.callTool('second_brain_memory_reconstruct', {
        repository: 'Kirjane/Unauthorized-Repo',
        repo_path: realRepo,
        query: '',
        include_episodic: false,
        rebuild_index: false,
      });
      assert.equal(resDisallowedReconstruct.isError, true);
      assert.match(resDisallowedReconstruct.structuredContent.error, /REPOSITORY_NOT_ALLOWED/);

      // R-02: rebuild_from_git=true without repo_path fails closed instead of silently skipping rebuild!
      const resRebuildNoPath = await client.callTool('second_brain_memory_recall', {
        repository: 'Kirjane/Operation-FORGE.kirion',
        query: 'anchored',
        rebuild_from_git: true,
      });
      assert.equal(resRebuildNoPath.isError, true);
      assert.match(resRebuildNoPath.structuredContent.error, /REPO_PATH_REQUIRED_FOR_GIT_REBUILD/);
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // Reconstruct fresh session over live stdio + verify strict final rendered budget + R-03 constitutional_rules enforcement!
    const updatedMissionPayload = { ...missionPayload, expected_head_sha: newHead };
    const updatedMissionEnv = {
      payload: updatedMissionPayload,
      issuer_signature: signDomainPayloadFixture(DOMAIN_TAGS.MISSION, updatedMissionPayload, issuerKp.privateKey),
    };
    const resReconstruct = await client.callTool('second_brain_memory_reconstruct', {
      repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, query: 'anchored', mission_envelope_json: JSON.stringify(updatedMissionEnv), max_bytes: 16384,
    });
    assert.notEqual(resReconstruct.isError, true, JSON.stringify(resReconstruct));
    assert.equal(resReconstruct.structuredContent.index_rebuilt, true);
    assert.match(resReconstruct.structuredContent.compacted_context, /RULE-MCP-1: Never bypass anchored Ed25519 verifier\./);

    // R-03: Omitting a verified constitutional rule in caller_obligations.constitutional_rules fails closed over live MCP!
    const resOmitConstRule = await client.callTool('second_brain_memory_reconstruct', {
      repository: 'Kirjane/Operation-FORGE.kirion',
      repo_path: realRepo,
      query: 'anchored',
      mission_envelope_json: JSON.stringify(updatedMissionEnv),
      caller_obligations: {
        source_sha: newHead,
        constitutional_rules: ['[AGENTS.md | RULE-MCP-1] RULE-MCP-1: Never bypass anchored Ed25519 verifier.'],
      },
      max_bytes: 16384,
    });
    assert.equal(resOmitConstRule.isError, true);
    assert.match(resOmitConstRule.structuredContent.error, /OBLIGATION_OMITTED_OR_SUBSTITUTED: missing constitutional_rule/);

    const resBudgetFail = await client.callTool('second_brain_memory_reconstruct', {
      repository: 'Kirjane/Operation-FORGE.kirion', repo_path: realRepo, query: 'anchored', mission_envelope_json: JSON.stringify(updatedMissionEnv), max_bytes: 512,
    });
    assert.equal(resBudgetFail.isError, true);
    assert.match(resBudgetFail.structuredContent.error, /MANDATORY_OBLIGATIONS_EXCEED_BUDGET/);
  } finally {
    if (client) await client.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
