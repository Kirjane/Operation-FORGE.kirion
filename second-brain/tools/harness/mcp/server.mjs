#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import * as z from 'zod/v4';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const secondBrainRoot = path.resolve(here, '..', '..', '..');
const forgeRoot = path.resolve(secondBrainRoot, '..');
const runtime = require('../lib/runtime.js');
const { buildBootstrapToolResponse } = require('../lib/mcp-bootstrap.js');
const { scanAndRedact } = require('../lib/threat-scanner.js');
const { compactEngineeringContext } = require('../lib/context-compactor.js');
const { recallEphemeralMemory } = require('../lib/episodic-index.js');

const journeySchema = z.object({
  id: z.string().regex(/^[a-z0-9][a-z0-9._-]*$/),
  description: z.string().min(1),
  method: z.string().optional(),
  path: z.string().optional(),
});
const featurePinSchema = z.strictObject({
  feature_id: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/),
  manifest_sha256: z.string().regex(/^[a-f0-9]{64}$/),
});
const taskSchema = z.object({
  version: z.literal(1),
  id: z.string().min(1),
  intent: z.string().min(1),
  type: z.string().optional(),
  project_origin: z.enum(['GREENFIELD', 'BROWNFIELD']).optional(),
  work_mode: z.enum(['DISCOVERY', 'IN_FLIGHT', 'MAINTENANCE', 'RECOVERY', 'PAUSED']).optional(),
  constraints: z.array(z.string()).optional(),
  signals: z.record(z.string(), z.boolean()).optional(),
  unknown_signals: z.array(z.string()).optional(),
  risk_overrides: z.record(z.string(), z.number().int().min(0).max(4)).optional(),
  primary_journeys: z.array(journeySchema).optional(),
  feature_context: featurePinSchema.optional(),
  repository: z.object({ path: z.string().optional(), branch: z.string().optional(), sha: z.string().optional() }).optional(),
  acceptance: z.array(z.string()).optional(),
  include_empirical: z.boolean().optional(),
});
const intakeSchema = z.object({
  intent: z.string().min(1),
  id: z.string().optional(),
  type: z.string().optional(),
  project_origin: z.enum(['GREENFIELD', 'BROWNFIELD']).optional(),
  work_mode: z.enum(['DISCOVERY', 'IN_FLIGHT', 'MAINTENANCE', 'RECOVERY', 'PAUSED']).optional(),
  constraints: z.array(z.string()).optional(),
  signals: z.record(z.string(), z.boolean()).optional(),
  unknown_signals: z.array(z.string()).optional(),
  risk_overrides: z.record(z.string(), z.number().int().min(0).max(4)).optional(),
  primary_journeys: z.array(journeySchema).optional(),
  feature_context: featurePinSchema.optional(),
  repository: z.object({ path: z.string().optional(), branch: z.string().optional(), sha: z.string().optional() }).optional(),
  acceptance: z.array(z.string()).optional(),
  include_empirical: z.boolean().optional(),
});
const claimSchema = z.object({
  status: z.enum(['PASS', 'FAIL', 'UNKNOWN']),
  levels: z.array(z.enum(['INTENDED', 'IMPLEMENTED', 'TESTED', 'OBSERVED', 'DURABLE', 'DEPLOYED', 'VERIFIED'])),
  detail: z.string().optional(),
  source: z.string().optional(),
  sha: z.string().optional(),
  observed_at: z.string().optional(),
});
const evidenceSchema = z.object({ version: z.literal(1), claims: z.record(z.string(), claimSchema) });
const stageSchema = z.enum(['BOOTSTRAP', 'PRE_DESIGN', 'PRE_IMPLEMENTATION', 'PRE_DELIVERY', 'POST_DEPLOY', 'POST_VERIFY']);

function output(data, summary) {
  return { content: [{ type: 'text', text: summary || JSON.stringify(data) }], structuredContent: data };
}
function toolHandler(fn) {
  return async args => {
    try { return await fn(args); }
    catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { isError: true, content: [{ type: 'text', text: `HARNESS ERROR: ${msg}` }], structuredContent: { error: msg } };
    }
  };
}

function resolveAllowedRepo(repoPath) {
  const candidate = fs.realpathSync(path.resolve(repoPath));
  const raw = process.env.PSB_HARNESS_ALLOWED_REPO_ROOTS || '';
  if (!raw.trim()) return candidate;
  const roots = raw.split(path.delimiter).map(x => x.trim()).filter(Boolean).map(x => fs.realpathSync(path.resolve(x)));
  const ok = roots.some(root => {
    const rel = path.relative(root, candidate);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  });
  if (!ok) throw new Error(`repository.path is outside PSB_HARNESS_ALLOWED_REPO_ROOTS: ${candidate}`);
  return candidate;
}

function createHarnessServer() {
  const server = new McpServer(
    { name: 'operation-forge-second-brain', version: '2.0.0-supervised' },
    { capabilities: { tools: {} } },
  );

  // 1. Doctor
  server.registerTool('second_brain_doctor', {
    title: 'Second Brain Harness Doctor',
    description: 'Verify Git-only cognition harness configuration, lanes, gates, and runtime provenance.',
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async () => {
    const r = runtime.doctor(secondBrainRoot);
    return output(r, `Harness doctor: ${r.verdict}; ${r.errors.length} error(s), ${r.warnings.length} warning(s).`);
  }));

  // 2. Intake (with graduated PIO consequence floors + profile/frontend routing)
  server.registerTool('second_brain_intake', {
    title: 'Second Brain Task Intake',
    description: 'Normalize raw intent, classify task, evaluate graduated PIO consequence floors, and return deterministic profile/skill/lane routing.',
    inputSchema: intakeSchema,
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async args => {
    const input = JSON.parse(JSON.stringify(args));
    if (input.repository?.path) input.repository.path = resolveAllowedRepo(input.repository.path);
    const r = runtime.intake(input, { root: secondBrainRoot, forgeRoot, taskBaseDir: process.cwd() });
    return output(r, `Task ${r.task.id}: ${r.classification.status === 'RESOLVED' ? r.classification.type : 'BLOCKED'}; risk=${r.risk?.mode || 'N/A'}; stop=${r.stop}.`);
  }));

  // 3. Bootstrap (bounded 16-32KB compacted context, Git-only, opt-in FCI)
  server.registerTool('second_brain_bootstrap', {
    title: 'Second Brain Cognition Bootstrap',
    description: 'Compile bounded (16-32KB) omission-aware routed context pack, exact source hashes, risk floors, and gates.',
    inputSchema: z.object({ task: taskSchema, include_context: z.boolean().default(true) }),
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async ({ task, include_context }) => {
    const copy = JSON.parse(JSON.stringify(task));
    if (copy.repository?.path) copy.repository.path = resolveAllowedRepo(copy.repository.path);
    const r = runtime.bootstrapTask(copy, { root: secondBrainRoot, forgeRoot, taskBaseDir: process.cwd(), writeArtifacts: false });
    return buildBootstrapToolResponse(r, include_context);
  }));

  // 4. Evaluate
  server.registerTool('second_brain_evaluate', {
    title: 'Second Brain Gate Evaluation',
    description: 'Evaluate E0-E7 evidence claims against applicable lifecycle gates.',
    inputSchema: z.object({ task: taskSchema, evidence: evidenceSchema, through_stage: stageSchema.default('PRE_DELIVERY') }),
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async ({ task, evidence, through_stage }) => {
    const copy = JSON.parse(JSON.stringify(task));
    if (copy.repository?.path) copy.repository.path = resolveAllowedRepo(copy.repository.path);
    const r = runtime.evaluateTask(copy, evidence, { root: secondBrainRoot, forgeRoot, taskBaseDir: process.cwd(), throughStage: through_stage });
    return output(r, `Gate evaluation through ${through_stage}: ${r.verdict}; ${r.blocking_failures} blocking failure(s).`);
  }));

  // 5. Scan (stateless threat-scanner.js using shared security/secret-patterns.json)
  server.registerTool('second_brain_scan', {
    title: 'Second Brain Threat & Secret Scanner',
    description: 'Scan untrusted ingress (issue comments, handbacks, logs) for invisible Unicode smuggling, prompt injection, and shared secret patterns.',
    inputSchema: z.object({ text: z.string() }),
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async ({ text }) => {
    const r = scanAndRedact(text, { forgeRoot });
    return output(r, `Scan safe=${r.safe}; threats=${r.threat_detected}; secrets_redacted=${r.secrets_redacted.length}.`);
  }));

  // 6. Context Compact (obligation-locked 16-32KB compaction)
  server.registerTool('second_brain_context_compact', {
    title: 'Second Brain Obligation-Locked Context Compactor',
    description: 'Deterministically compact engineering context to <=32KB while locking exact SHA, authority rules, consequence floors, and open blockers.',
    inputSchema: z.object({
      repo: z.string().optional(),
      branch: z.string().optional(),
      exact_sha: z.string().optional(),
      risk_mode: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
      authority_rules: z.array(z.string()).optional(),
      consequence_floors: z.array(z.any()).optional(),
      open_blockers: z.array(z.string()).optional(),
      evidence_links: z.array(z.string()).optional(),
      documents: z.array(z.object({ path: z.string(), content: z.string() })).optional(),
      hypotheses: z.array(z.string()).optional(),
      max_bytes: z.number().int().min(2048).max(32768).default(24576),
    }),
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async args => {
    const r = compactEngineeringContext(args, { maxBytes: args.max_bytes, forgeRoot });
    return output(r, `Compacted ${r.original_bytes}B -> ${r.compacted_bytes}B (saved ${r.bytes_saved}B; obligations_preserved=${r.obligations_preserved}).`);
  }));

  // 7. Memory Recall (strictly ephemeral, read-only BM25 over target repo .forge/ with mechanical Git VERIFIED->STALE decay)
  server.registerTool('second_brain_memory_recall', {
    title: 'Second Brain Ephemeral .forge/ Memory Recall',
    description: 'Strictly ephemeral, read-only BM25 search over target repo Git-tracked .forge/ files with mechanical Git anchored_sha/anchored_paths VERIFIED->STALE decay. Hard-excludes examples/empirical/ by default.',
    inputSchema: z.object({
      repo_path: z.string().optional(),
      query: z.string().min(1),
      limit: z.number().int().min(1).max(20).default(5),
      include_empirical: z.boolean().default(false),
    }),
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  }, toolHandler(async ({ repo_path, query, limit, include_empirical }) => {
    const target = repo_path ? resolveAllowedRepo(repo_path) : forgeRoot;
    const r = recallEphemeralMemory(target, query, { limit, includeEmpirical: include_empirical, forgeRoot });
    return output(r, `Recalled ${r.results.length} record(s) from ${r.indexed_count} ephemeral .forge/ entries (empirical_excluded=${r.empirical_excluded}).`);
  }));

  return server;
}

if (process.argv.includes('--stdio') || process.argv.length <= 2) {
  void serveStdio(() => createHarnessServer());
}

export { createHarnessServer };
