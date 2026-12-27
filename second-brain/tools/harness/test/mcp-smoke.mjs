#!/usr/bin/env node
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.resolve(here, '..', 'mcp', 'server.mjs');
const forgeRoot = path.resolve(here, '..', '..', '..', '..');

const EXPECTED_TOOLS = [
  'second_brain_doctor',
  'second_brain_intake',
  'second_brain_bootstrap',
  'second_brain_evaluate',
  'second_brain_scan',
  'second_brain_context_compact',
  'second_brain_memory_recall',
].sort();

function createStdioClient() {
  const child = spawn(process.execPath, [serverPath, '--stdio'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  const pending = new Map();
  let nextId = 1;

  child.stdout.on('data', chunk => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    }
  });

  function request(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${method}`)), 10000);
      pending.set(id, {
        resolve: v => { clearTimeout(timer); resolve(v); },
        reject: e => { clearTimeout(timer); reject(e); },
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  return { request, notify, close: () => child.kill() };
}

test('live stdio MCP server exposes exact 7 tools and passes zero-skip smoke assertions', async () => {
  const client = createStdioClient();
  try {
    const init = await client.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'forge-smoke', version: '1.0.0' },
    });
    assert.ok(init.serverInfo.name);
    client.notify('notifications/initialized', {});

    const listed = await client.request('tools/list', {});
    const names = listed.tools.map(t => t.name).sort();
    assert.deepEqual(names, EXPECTED_TOOLS);

    const doc = await client.request('tools/call', { name: 'second_brain_doctor', arguments: {} });
    assert.equal(doc.isError, undefined);
    assert.equal(doc.structuredContent.verdict, 'PASS');

    const intake = await client.request('tools/call', {
      name: 'second_brain_intake',
      arguments: {
        intent: 'Implement POS payment screen with ledger reconciliation',
        signals: { ui: true, financial: true },
      },
    });
    assert.equal(intake.isError, undefined);
    assert.ok(['HIGH', 'CRITICAL'].includes(intake.structuredContent.risk.mode));
    assert.equal(intake.structuredContent.route.empirical_excluded, true);
    assert.ok(intake.structuredContent.route.frontend_activation.required_domains.includes('evidence'));

    const scan = await client.request('tools/call', {
      name: 'second_brain_scan',
      arguments: { text: 'APP_KEY=base64:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456=' },
    });
    assert.equal(scan.structuredContent.secrets_redacted.includes('laravel_app_key'), true);

    const recall = await client.request('tools/call', {
      name: 'second_brain_memory_recall',
      arguments: { repo_path: forgeRoot, query: 'Genesis supervised authority', limit: 3 },
    });
    assert.equal(recall.structuredContent.ephemeral_only, true);
    assert.equal(recall.structuredContent.empirical_excluded, true);
    assert.ok(recall.structuredContent.indexed_count > 0);
  } finally {
    client.close();
  }
});
