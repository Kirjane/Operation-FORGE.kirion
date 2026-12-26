#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { readJson, forgeRoot } = require('./lib/io');
const { doctor, bootstrapTask, evaluateTask, intake } = require('./lib/runtime');
const { scanAndRedact } = require('./lib/threat-scanner');
const { compactEngineeringContext } = require('./lib/context-compactor');
const { recallEphemeralMemory } = require('./lib/episodic-index');

function arg(name) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : null; }
function has(name) { return process.argv.includes(name); }
function out(v) { process.stdout.write(JSON.stringify(v, null, 2) + '\n'); }

const cmd = process.argv[2];
try {
  if (cmd === 'doctor') {
    const r = doctor();
    out(r);
    process.exit(r.verdict === 'PASS' ? 0 : 1);
  }
  if (cmd === 'intake') {
    const intent = arg('--intent');
    const file = arg('--task');
    const input = file ? readJson(file) : { intent, id: arg('--id') || undefined, type: arg('--type') || undefined };
    const r = intake(input, { taskBaseDir: file ? path.dirname(path.resolve(file)) : process.cwd() });
    out(r);
    process.exit(r.stop ? 2 : 0);
  }
  if (cmd === 'bootstrap') {
    const file = arg('--task');
    if (!file) throw new Error('bootstrap requires --task <file>');
    const r = bootstrapTask(readJson(file), {
      outDir: arg('--out') || undefined,
      taskBaseDir: path.dirname(path.resolve(file)),
      writeArtifacts: !has('--no-write'),
    });
    out(r);
    process.exit(r.classification.status === 'RESOLVED' && r.context.status === 'RESOLVED' ? 0 : 2);
  }
  if (cmd === 'evaluate') {
    const tf = arg('--task'), ef = arg('--evidence');
    if (!tf || !ef) throw new Error('evaluate requires --task <file> --evidence <file>');
    const r = evaluateTask(readJson(tf), readJson(ef), {
      throughStage: arg('--stage') || 'PRE_DELIVERY',
      taskBaseDir: path.dirname(path.resolve(tf)),
    });
    out(r);
    process.exit(r.verdict === 'PASS' ? 0 : 2);
  }
  if (cmd === 'scan') {
    const file = arg('--file');
    const text = file ? fs.readFileSync(file, 'utf8') : (arg('--text') || fs.readFileSync(0, 'utf8'));
    const r = scanAndRedact(text);
    out(r);
    process.exit(r.threat_detected ? 2 : 0);
  }
  if (cmd === 'compact') {
    const file = arg('--input');
    if (!file) throw new Error('compact requires --input <json-file>');
    const maxBytes = arg('--max-bytes') ? Number(arg('--max-bytes')) : 24576;
    const r = compactEngineeringContext(readJson(file), { maxBytes });
    out(r);
    process.exit(0);
  }
  if (cmd === 'recall') {
    const repo = arg('--repo') || forgeRoot();
    const query = arg('--query');
    if (!query) throw new Error('recall requires --query <text>');
    const limit = arg('--limit') ? Number(arg('--limit')) : 5;
    const r = recallEphemeralMemory(repo, query, { limit, includeEmpirical: has('--include-empirical') });
    out(r);
    process.exit(0);
  }
  console.error('Usage: node second-brain/tools/harness/cli.js <doctor|intake|bootstrap|evaluate|scan|compact|recall> [options]');
  process.exit(1);
} catch (err) {
  console.error(`HARNESS ERROR: ${err.message}`);
  process.exit(1);
}
