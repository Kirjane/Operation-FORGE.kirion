import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { sha256 } = require('../lib/io.js');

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

test('Q-10: real MCP stdio client/server transport lists and invokes all converged experiential tools', { skip: !fs.existsSync(mcpDepsPath) }, async () => {
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-repo-'));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'forge-mcp-state-'));
  const repoName = 'Kirjane/Mcp-Target';
  let client;
  try {
    git(repoRoot, ['init', '-b', 'main']);
    fs.mkdirSync(path.join(repoRoot, 'memory', 'records'), { recursive: true });
    fs.writeFileSync(path.join(repoRoot, 'memory', 'README.md'), '# Target Memory\n', 'utf8');
    git(repoRoot, ['add', '.']);
    git(repoRoot, ['commit', '-m', 'chore: init']);
    git(repoRoot, ['checkout', '-b', 'feat/mcp-proof']);
    const head = git(repoRoot, ['rev-parse', 'HEAD']);

    client = startStdioMcpClient({
      PSB_HARNESS_SESSION_KEY: 'test-signing-key-for-mcp-stdio-transport-proof-32b',
      PSB_HARNESS_STATE_DIR: stateDir,
      PSB_MEMORY_ALLOWED_REPOSITORIES: repoName,
      PSB_HARNESS_ALLOWED_REPO_ROOTS: repoRoot,
    });

    const init = await client.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'forge-qualification-client', version: '1.0.0' },
    });
    assert.equal(init.serverInfo.name, 'project-second-brain-cognition-harness');
    client.notify('notifications/initialized', {});

    // 1. Verify all 16 tools are exposed over real MCP stdio
    const listed = await client.request('tools/list', {});
    const toolNames = listed.tools.map(t => t.name).sort();
    for (const expected of [
      'second_brain_doctor',
      'second_brain_handback_capture',
      'second_brain_memory_recall',
      'second_brain_memory_reconstruct',
      'second_brain_memory_promote',
      'second_brain_experience_distill',
      'second_brain_skill_propose',
      'second_brain_context_compact',
    ]) {
      assert.ok(toolNames.includes(expected), `missing MCP tool: ${expected}`);
    }
    assert.equal(toolNames.length, 16);

    // 2. Capture handback over MCP stdio
    const capRes = await client.request('tools/call', {
      name: 'second_brain_handback_capture',
      arguments: {
        repository: repoName,
        issue: '44',
        comment: '888',
        source_updated_at: '2026-12-10T13:00:00Z',
        candidate_sha: head,
        subject_key: 'mcp:stdio-proof',
        author_id: 'antigravity-writer',
        records: [{ kind: 'DECISION', text: 'On-demand stdio MCP server requires no persistent Hermes daemon.' }],
      },
    });
    assert.ok(!capRes.isError, JSON.stringify(capRes));
    assert.equal(capRes.structuredContent.created, true);
    assert.equal(capRes.structuredContent.candidate.canonical_memory_mutated, false);

    // 3. Self-approval refused over MCP stdio even on verified candidate
    const verifiedCandidate = {
      ...capRes.structuredContent.candidate,
      source_verified: true,
      source_attestation: { attestation_ref: 'att-44-888', verified_at: '2026-12-10T13:01:00Z', verifier: 'test-attester', git_object_type: 'commit' },
    };
    const selfPromote = await client.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: {
        repo_path: repoRoot,
        expected_base_sha: head,
        candidate: verifiedCandidate,
        authority_grant: {
          grant_ref: 'GRANT-SELF',
          reviewer_id: 'antigravity-writer',
          author_id: 'antigravity-writer',
          decision: 'APPROVED',
        },
      },
    });
    assert.equal(selfPromote.isError, true);
    assert.match(selfPromote.structuredContent.error, /SELF_APPROVAL_DENIED/);

    // 4. Independent non-author promotion succeeds on isolated branch
    const goodPromote = await client.request('tools/call', {
      name: 'second_brain_memory_promote',
      arguments: {
        repo_path: repoRoot,
        expected_base_sha: head,
        candidate: verifiedCandidate,
        authority_grant: {
          grant_ref: 'GRANT-NOX-44',
          reviewer_id: 'kirion-nox',
          author_id: 'antigravity-writer',
          decision: 'APPROVED',
        },
      },
    });
    assert.ok(!goodPromote.isError, JSON.stringify(goodPromote));
    assert.equal(goodPromote.structuredContent.promoted, true);

    // 5. Rebuild episodic index & recall over MCP stdio
    const recallRes = await client.request('tools/call', {
      name: 'second_brain_memory_recall',
      arguments: {
        repository: repoName,
        repo_path: repoRoot,
        rebuild_from_git: true,
        query: 'persistent Hermes daemon',
      },
    });
    assert.ok(!recallRes.isError, JSON.stringify(recallRes));
    assert.equal(recallRes.structuredContent.rebuild.records_indexed, 1);
    assert.equal(recallRes.structuredContent.search.hit_count, 1);

    // 6. Fresh-session reconstruction over MCP stdio
    const reconRes = await client.request('tools/call', {
      name: 'second_brain_memory_reconstruct',
      arguments: {
        repository: repoName,
        repo_path: repoRoot,
        query: 'stdio MCP',
        obligations: {
          authority_rules: ['No self-approval'],
          mission_state: 'ACTIVE: MCP stdio qualification',
          source_sha: head,
          safety_constraints: ['No protected ref mutation'],
          open_blockers: ['Pending Nox review'],
          evidence_links: ['https://github.com/Kirjane/Operation-FORGE.kirion/issues/44'],
        },
      },
    });
    assert.ok(!reconRes.isError, JSON.stringify(reconRes));
    assert.equal(reconRes.structuredContent.manifest.obligations_verified, true);
    assert.match(reconRes.structuredContent.compacted_context, /On-demand stdio MCP server/);

    // 7. Experience distillation & skill diff proposal over MCP stdio
    const distRes = await client.request('tools/call', {
      name: 'second_brain_experience_distill',
      arguments: {
        session_id: 'mcp-sess-1',
        mission_id: 'M-MCP-1',
        repository: repoName,
        observed_sha: head,
        author_id: 'antigravity-writer',
        observations: [{
          failure_signature: 'MISSING_STDIO_FRAMING',
          root_cause: 'Banner printed to stdout corrupted MCP JSON-RPC framing.',
          proposed_guidance: 'Write all server diagnostics strictly to stderr.',
          discriminating_test_name: 'test_mcp_stdio_framing',
          target_skill_name: 'kirion-testing',
        }],
      },
    });
    assert.ok(!distRes.isError, JSON.stringify(distRes));
    assert.equal(distRes.structuredContent.receipt.outcome, 'PROPOSALS_EMITTED');
    assert.equal(distRes.structuredContent.receipt.canonical_memory_mutated, false);

    const baseSkill = '---\nname: kirion-testing\ndescription: Testing\n---\nKeep stdout clean.\n';
    const baseHash = sha256(baseSkill);
    const skillRes = await client.request('tools/call', {
      name: 'second_brain_skill_propose',
      arguments: {
        skill_id: 'kirion-testing',
        baseline_path: '.agents/skills/kirion-testing/SKILL.md',
        baseline_commit_sha: head,
        baseline_blob_sha: 'd'.repeat(40),
        baseline_sha256: baseHash,
        baseline_content: baseSkill,
        proposed_content: baseSkill + 'Route all MCP diagnostics to stderr.\n',
        read_verified_sha256: baseHash,
        author_id: 'antigravity-writer',
        mission_id: 'M-MCP-1',
        observed_sha: head,
        rationale: 'Prevent MCP stdio protocol corruption.',
        discriminating_test_name: 'test_mcp_stdio_framing',
      },
    });
    assert.ok(!skillRes.isError, JSON.stringify(skillRes));
    assert.equal(skillRes.structuredContent.canonical_arsenal_mutated, false);
  } finally {
    if (client) await client.close();
    fs.rmSync(repoRoot, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
