#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const { readJson, forgeRoot } = require('./lib/io');
const { doctor, bootstrapTask, evaluateTask, intake } = require('./lib/runtime');
const { scanAndRedact } = require('./lib/threat-scanner');
const { compactEngineeringContext } = require('./lib/context-compactor');
const { recallEphemeralMemory } = require('./lib/episodic-index');
const { formatLessonHandback } = require('./lib/handback');

function arg(name) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : null; }
function has(name) { return process.argv.includes(name); }
function out(v) { process.stdout.write(JSON.stringify(v, null, 2) + '\n'); }

const SUBCOMMAND_HELP = {
  doctor: 'Usage: cli.js doctor\n  Validate Second Brain manifests, schemas, and repository bindings.',
  intake: 'Usage: cli.js intake (--intent "<text>" [--id <id>] [--type <type>] | --task <task.json>)\n  Classify task origin, work mode, risk class, consequence floors, and required surfaces.',
  bootstrap: 'Usage: cli.js bootstrap --task <task.json> [--out <dir>] [--no-write]\n  Compile bounded context pack and write bootstrap artifacts (unless --no-write).',
  evaluate: 'Usage: cli.js evaluate --task <task.json> --evidence <evidence.json> [--stage <stage>]\n  Evaluate task evidence against Second Brain stage obligations.',
  scan: 'Usage: cli.js scan (--file <path> | --text "<text>" | stdin)\n  Scan untrusted text for prompt-injection threats and redact secret patterns.',
  compact: 'Usage: cli.js compact --input <json-file> [--max-bytes <n>]\n  Compact engineering context into an obligation-locked <=32 KB pack.',
  recall: 'Usage: cli.js recall --query "<text>" [--repo <path>] [--limit <n>] [--include-empirical]\n  Query ephemeral read-only BM25 episodic index with Git VERIFIED->STALE decay.',
  handback: 'Usage: cli.js handback (--input <json-file> | --no-lesson [--reason "<text>"] | --title "<text>" --summary "<text>" [--id <id>] [--sha <sha>] [--paths <p1,p2>] [--standing <VERIFIED|SUPPORTED|HYPOTHESIS>])\n  Format a threat-scanned, secret-redacted .forge/LESSONS.md handback snippet or NO_LESSON_EXTRACTED receipt.',
};

const GENERAL_HELP = [
  'Usage: node second-brain/tools/harness/cli.js <command> [options]',
  '',
  'Commands:',
  '  doctor     Validate Second Brain manifests, schemas, and repo bindings',
  '  intake     Classify task intent (--intent "..." or --task <file>)',
  '  bootstrap  Compile bounded context pack (--task <file> [--out <dir>] [--no-write])',
  '  evaluate   Evaluate stage evidence (--task <file> --evidence <file> [--stage <stage>])',
  '  scan       Scan and redact untrusted text (--file <path> | --text "..." | stdin)',
  '  compact    Compact engineering context (--input <json-file> [--max-bytes <n>])',
  '  recall     Query ephemeral episodic memory (--query "..." [--repo <path>] [--limit <n>])',
  '  handback   Format threat-scanned .forge/LESSONS.md handback (--input <file> | --title/--summary | --no-lesson)',
  '',
  'Run `cli.js <command> --help` for subcommand options.',
].join('\n');

const VALUE_FLAGS = new Set([
  '--intent', '--task', '--id', '--type', '--out',
  '--evidence', '--stage', '--file', '--text',
  '--input', '--max-bytes', '--repo', '--query', '--limit',
  '--title', '--summary', '--reason', '--sha', '--paths', '--standing',
]);

function hasStandaloneHelp(argv) {
  for (let i = 3; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') break;
    if (token === '--help' || token === '-h') return true;
    if (VALUE_FLAGS.has(token)) i += 1;
  }
  return false;
}

const cmd = process.argv[2];
try {
  if (!cmd) {
    process.stderr.write(GENERAL_HELP + '\n');
    process.exit(1);
  }
  if (cmd === '--help' || cmd === '-h') {
    process.stdout.write(GENERAL_HELP + '\n');
    process.exit(0);
  }
  if (cmd === 'help') {
    const topic = process.argv[3];
    if (topic && Object.hasOwn(SUBCOMMAND_HELP, topic)) {
      process.stdout.write(SUBCOMMAND_HELP[topic] + '\n');
      process.exit(0);
    }
    if (topic) {
      process.stderr.write(`Unknown command: ${topic}\n${GENERAL_HELP}\n`);
      process.exit(1);
    }
    process.stdout.write(GENERAL_HELP + '\n');
    process.exit(0);
  }
  if (Object.hasOwn(SUBCOMMAND_HELP, cmd) && hasStandaloneHelp(process.argv)) {
    process.stdout.write(SUBCOMMAND_HELP[cmd] + '\n');
    process.exit(0);
  }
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
  if (cmd === 'handback') {
    const file = arg('--input');
    let input;
    if (file) {
      input = readJson(file);
    } else if (has('--no-lesson')) {
      input = { no_lesson: true, reason: arg('--reason') || undefined };
    } else {
      const title = arg('--title');
      const summary = arg('--summary');
      if (!title || !summary) throw new Error('handback requires --input <json-file>, --no-lesson, or --title "<text>" --summary "<text>"');
      const rawPaths = arg('--paths');
      input = {
        id: arg('--id') || undefined,
        title,
        summary,
        anchored_sha: arg('--sha') || undefined,
        anchored_paths: rawPaths ? rawPaths.split(',').map(p => p.trim()).filter(Boolean) : undefined,
        standing: arg('--standing') || undefined,
      };
    }
    const r = formatLessonHandback(input);
    out(r);
    process.exit(r.status === 'BLOCKED_THREAT' ? 2 : 0);
  }
  console.error('Usage: node second-brain/tools/harness/cli.js <doctor|intake|bootstrap|evaluate|scan|compact|recall|handback> [options]');
  process.exit(1);
} catch (err) {
  console.error(`HARNESS ERROR: ${err.message}`);
  process.exit(1);
}
