#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {McpServer,createMcpHandler} from '@modelcontextprotocol/server';
import {serveStdio} from '@modelcontextprotocol/server/stdio';
import {localhostHostValidation,localhostOriginValidation,toNodeHandler} from '@modelcontextprotocol/node';
import * as z from 'zod/v4';
import {SessionStore,defaultStateDirectory} from './store.mjs';
import {captureHandback,loadStoredHandbackCandidate} from './handback-memory.mjs';

const require=createRequire(import.meta.url);
const here=path.dirname(fileURLToPath(import.meta.url));
const repoRoot=path.resolve(here,'..','..','..');
const runtime=require('../lib/runtime.js');
const lifecycle=require('../lib/lifecycle.js');
const {buildBootstrapToolResponse}=require('../lib/mcp-bootstrap.js');
const {assertNormativeIngressValue,parseStrictJson}=require('../lib/canonical-json.js');
const {memoryAuthorityFromEnvironment}=require('../lib/memory-authority.js');
const {promoteMemoryCandidate,recoverMemoryPromotion}=require('../lib/memory-lifecycle.js');
const {ingestEpisode,rebuildFromGitMemory,searchEpisodicMemory}=require('../lib/episodic-index.js');
const {distillSessionExperience,proposeSkillDiff}=require('../lib/experience-distiller.js');
const {compactEngineeringContext,reconstructFreshSessionContext}=require('../lib/context-compactor.js');
const store=new SessionStore();
const {hostFromEnvironment}=require('../lib/fci/host-policy.js');
const featureContextHost=hostFromEnvironment();

function allowedMemoryRepositories(){
  return (process.env.PSB_MEMORY_ALLOWED_REPOSITORIES||'').split(',').map(x=>x.trim()).filter(Boolean);
}
function activeMemoryAuthorityVerifier(){
  return memoryAuthorityFromEnvironment(process.env,{stateDirectory:defaultStateDirectory()});
}
const rawPayloadObjectSchema=z.custom(val=>val!==null&&typeof val==='object'&&!Array.isArray(val),'Expected JSON object payload');
function resolveStrictEnvelope(objVal,rawJsonVal,label,{required=false}={}){
  if(rawJsonVal!==undefined){
    if(objVal!==undefined) throw new Error(`AMBIGUOUS_ENVELOPE_INPUT: supply either ${label} or ${label}_json, not both`);
    const parsed=parseStrictJson(rawJsonVal);
    assertNormativeIngressValue(parsed);
    return parsed;
  }
  if(objVal!==undefined){
    assertNormativeIngressValue(objVal);
    return objVal;
  }
  if(required) throw new Error(`MISSING_SIGNED_ENVELOPE: ${label}`);
  return null;
}

const journeySchema=z.object({id:z.string().regex(/^[a-z0-9][a-z0-9._-]*$/),description:z.string().min(1),method:z.string().optional(),path:z.string().optional()});
const featurePinSchema=z.strictObject({feature_id:z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/),manifest_sha256:z.string().regex(/^[a-f0-9]{64}$/)});
const taskSchema=z.object({
  version:z.literal(1),id:z.string().min(1),intent:z.string().min(1),type:z.string().optional(),
  constraints:z.array(z.string()).optional(),signals:z.record(z.string(),z.boolean()).optional(),risk_overrides:z.record(z.string(),z.number().int().min(0).max(4)).optional(),
  primary_journeys:z.array(journeySchema).optional(),feature_context:featurePinSchema.optional(),repository:z.object({path:z.string().optional(),branch:z.string().optional(),sha:z.string().optional()}).optional(),acceptance:z.array(z.string()).optional()
});
const claimSchema=z.object({status:z.enum(['PASS','FAIL','UNKNOWN']),levels:z.array(z.enum(['INTENDED','IMPLEMENTED','TESTED','OBSERVED','DURABLE','DEPLOYED','VERIFIED'])),detail:z.string().optional(),source:z.string().optional(),sha:z.string().optional(),observed_at:z.string().optional()});
const evidenceSchema=z.object({version:z.literal(1),claims:z.record(z.string(),claimSchema)});
const intakeSchema=z.object({intent:z.string().min(1),id:z.string().optional(),type:z.string().optional(),constraints:z.array(z.string()).optional(),signals:z.record(z.string(),z.boolean()).optional(),risk_overrides:z.record(z.string(),z.number().int().min(0).max(4)).optional(),primary_journeys:z.array(journeySchema).optional(),feature_context:featurePinSchema.optional(),repository:z.object({path:z.string().optional(),branch:z.string().optional(),sha:z.string().optional()}).optional(),acceptance:z.array(z.string()).optional()});
const stageSchema=z.enum(['BOOTSTRAP','PRE_DESIGN','PRE_IMPLEMENTATION','PRE_DELIVERY','POST_DEPLOY','POST_VERIFY']);

function output(data,summary){return {content:[{type:'text',text:summary||JSON.stringify(data)}],structuredContent:data};}
function errorMessage(err){return err instanceof Error?err.message:String(err);}
function toolHandler(fn){return async args=>{try{return await fn(args);}catch(err){return {isError:true,content:[{type:'text',text:`HARNESS ERROR: ${errorMessage(err)}`}],structuredContent:{error:errorMessage(err)}};}};}
function allowedRoots(){
  const raw=process.env.PSB_HARNESS_ALLOWED_REPO_ROOTS||'';
  return raw.split(path.delimiter).map(x=>x.trim()).filter(Boolean).map(x=>fs.realpathSync(path.resolve(x)));
}
function within(candidate,root){const rel=path.relative(root,candidate);return rel===''||(!rel.startsWith('..')&&!path.isAbsolute(rel));}
function normalizeServerTask(input){
  const task=JSON.parse(JSON.stringify(input));
  if(task.repository&&task.repository.path){
    const candidate=fs.realpathSync(path.resolve(task.repository.path)),roots=allowedRoots();
    if(!roots.length) throw new Error('repository.path is disabled until PSB_HARNESS_ALLOWED_REPO_ROOTS is configured');
    if(!roots.some(root=>within(candidate,root))) throw new Error(`repository.path is outside PSB_HARNESS_ALLOWED_REPO_ROOTS: ${candidate}`);
    const git=require('../lib/git.js').probeGitRepository(candidate);
    if(git.status==='RESOLVED'&&!roots.some(root=>within(fs.realpathSync(git.top_level),root))) throw new Error('Git repository root is outside the configured allowlist');
    task.repository.path=candidate;
  }
  return task;
}
function doctorFull(){
  const result=runtime.doctor(repoRoot),errors=[...(result.errors||[])];
  const file=path.join(repoRoot,'harness','schema','session.schema.json');
  if(!fs.existsSync(file)) errors.push('Missing schema session.schema.json');
  else {try{JSON.parse(fs.readFileSync(file,'utf8'));}catch(err){errors.push(`Invalid JSON schema session.schema.json: ${errorMessage(err)}`);}}
  return {...result,verdict:errors.length?'BLOCK':'PASS',errors};
}
function loadVerifiedSession(id){
  const session=store.load(id),verification=lifecycle.verifySessionIntegrity(session);
  if(!verification.valid) throw new Error(`stored lifecycle session failed integrity verification: ${verification.reason}`);
  return session;
}
function createHarnessServer(){
  const server=new McpServer({name:'project-second-brain-cognition-harness',version:'0.1.0'},{capabilities:{tools:{}}});

  server.registerTool('second_brain_doctor',{title:'Second Brain Harness Doctor',description:'Use this when you need to verify that the cognition harness configuration, lanes, gates, schemas, runtime fingerprint, and Git provenance are internally coherent before relying on it.',annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async()=>{const r=doctorFull();return output(r,`Harness doctor: ${r.verdict}; ${r.errors.length} error(s), ${r.warnings.length} warning(s).`);}));

  server.registerTool('second_brain_intake',{title:'Second Brain Task Intake',description:'Use this first when a user gives raw engineering intent. It normalizes the task, classifies it, infers signals, scores risk, and returns deterministic routing. Do not design or code when stop=true.',inputSchema:intakeSchema,annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{const input=normalizeServerTask(args),r=runtime.intake(input,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd()});return output(r,`Task ${r.task.id}: ${r.classification.status==='RESOLVED'?r.classification.type:'BLOCKED'}; stop=${r.stop}.`);}));

  server.registerTool('second_brain_bootstrap',{title:'Second Brain Cognition Bootstrap',description:'Use this after intake and before architecture selection or implementation. It compiles the deterministic routed Second Brain context pack, exact source hashes, risk result, Git reality, and current gates for the supplied normalized task.',inputSchema:z.object({task:taskSchema,include_context:z.boolean().default(true)}),annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async({task,include_context})=>{
    task=normalizeServerTask(task);const r=runtime.bootstrapTask(task,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd(),writeArtifacts:false});
    return buildBootstrapToolResponse(r,include_context);
  }));

  server.registerTool('second_brain_evaluate',{title:'Second Brain Gate Evaluation',description:'Use this whenever evidence changes and before making an engineering stage or delivery claim. It evaluates evidence against all applicable gates through the requested lifecycle stage.',inputSchema:z.object({task:taskSchema,evidence:evidenceSchema,through_stage:stageSchema.default('PRE_DELIVERY')}),annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async({task,evidence,through_stage})=>{task=normalizeServerTask(task);const r=runtime.evaluateTask(task,evidence,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd(),throughStage:through_stage});return output(r,`Gate evaluation through ${through_stage}: ${r.verdict}; ${r.blocking_failures} blocking failure(s).`);}));

  server.registerTool('second_brain_session_create',{title:'Second Brain Lifecycle Session Create',description:'Use this after the normalized task and cognition context are established to create the server-held lifecycle state. A deterministic session id prevents quietly resetting the same run to bypass gates.',inputSchema:z.object({task:taskSchema,evidence:evidenceSchema.optional(),through_stage:stageSchema.default('BOOTSTRAP')}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async({task,evidence,through_stage})=>{
    task=normalizeServerTask(task);const candidate=lifecycle.createSession(task,evidence||{version:1,claims:{}},{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd(),throughStage:through_stage});
    const persisted=store.create(candidate);const session=persisted.session,verification=lifecycle.verifySessionIntegrity(session);
    if(!verification.valid) throw new Error(`existing lifecycle session cannot be verified with the server signing key: ${verification.reason}`);
    if(session.run_id!==candidate.run_id) throw new Error('existing lifecycle session id collision with a different cognition run');
    return output({created:persisted.created,session_id:session.session_id,run_id:session.run_id,current_stage:session.current_stage,blocked_stage:session.blocked_stage,status:session.status,integrity_mode:session.integrity_mode,checkpoint:session.checkpoint||null},`Lifecycle ${session.session_id}: ${persisted.created?'created':'reused'} at ${session.current_stage||'NONE'}; status=${session.status}.`);
  }));

  server.registerTool('second_brain_session_status',{title:'Second Brain Lifecycle Session Status',description:'Use this to inspect the authoritative server-held lifecycle stage and last gate evaluation for an existing cognition run.',inputSchema:z.object({session_id:z.string().regex(/^session-[a-f0-9]{16}$/)}),annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async({session_id})=>{const session=loadVerifiedSession(session_id);return output({session_id:session.session_id,run_id:session.run_id,current_stage:session.current_stage,blocked_stage:session.blocked_stage,status:session.status,target_repository:session.target_repository,last_evaluation:session.last_evaluation,checkpoint:session.checkpoint||null,history_length:session.history.length,history_head:session.history.at(-1)?.event_sha256||null},`Lifecycle ${session_id}: stage=${session.current_stage||'NONE'}, status=${session.status}.`);}));

  server.registerTool('second_brain_session_advance',{title:'Second Brain Lifecycle Advance',description:'Use this only when attempting the next sequential engineering lifecycle stage. The server rejects skipped stages, stale cognition state, target-repository drift, tampered sessions, and failed BLOCK gates.',inputSchema:z.object({session_id:z.string().regex(/^session-[a-f0-9]{16}$/),task:taskSchema,evidence:evidenceSchema,to_stage:stageSchema}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}},toolHandler(async({session_id,task,evidence,to_stage})=>{
    task=normalizeServerTask(task);const session=loadVerifiedSession(session_id),r=lifecycle.advanceSession(session,task,evidence,to_stage,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd()});if(r.session) store.save(r.session);
    return output({verdict:r.verdict,status:r.status,reason:r.reason||null,session_id,current_stage:r.session?.current_stage||session.current_stage,blocked_stage:r.session?.blocked_stage||null,blocking_failures:r.session?.last_evaluation?.blocking_failures??null,stage_context:r.stage_context||null},`Lifecycle ${session_id}: ${r.status}; verdict=${r.verdict}${r.reason?`; ${r.reason}`:''}.`);
  }));

  server.registerTool('second_brain_session_refresh_target',{title:'Second Brain Target Reality Checkpoint',description:'Use this after implementation has changed the target repository and the intended state is committed and clean. It deliberately adopts the new exact Git reality so later stages cannot silently reason against stale source state.',inputSchema:z.object({session_id:z.string().regex(/^session-[a-f0-9]{16}$/),task:taskSchema,reason:z.string().min(1)}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async({session_id,task,reason})=>{
    task=normalizeServerTask(task);const session=loadVerifiedSession(session_id),r=lifecycle.refreshTarget(session,task,reason,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd()});if(r.session) store.save(r.session);
    return output({verdict:r.verdict,status:r.status,reason:r.reason||null,session_id,current_stage:r.session?.current_stage||session.current_stage,target_repository:r.session?.target_repository||session.target_repository},`Target checkpoint ${session_id}: ${r.status}; verdict=${r.verdict}.`);
  }));

  server.registerTool('second_brain_learning_candidate',{title:'Second Brain Failure Learning Candidate',description:'Use this after an OBSERVED or VERIFIED runtime failure to create a review-only learning candidate. This never mutates permanent doctrine automatically.',inputSchema:z.object({task:taskSchema,evidence:evidenceSchema,failure_claim:z.string().min(1),proposal:z.string().optional(),scope:z.string().optional(),confidence:z.enum(['LOW','MEDIUM','HIGH']).optional()}),annotations:{readOnlyHint:true,idempotentHint:true,openWorldHint:false}},toolHandler(async({task,evidence,failure_claim,proposal,scope,confidence})=>{task=normalizeServerTask(task);const r=runtime.learningCandidate(task,evidence,{root:repoRoot,featureContextHost,requireFeaturePolicy:true,taskBaseDir:process.cwd(),failureClaim:failure_claim,proposal,scope,confidence});return output(r,`Learning candidate ${r.id}: ${r.review_status}; doctrine_mutated=${r.doctrine_mutated}.`);}));

  server.registerTool('second_brain_handback_capture',{title:'Second Brain Issue Handback Capture',description:'At worker handback, capture bounded issue-comment claims for human review. Source pointers are caller-reported, not verified. Optional Ed25519 agent signature cryptographically binds author_id without trusting launcher env vars. Never submit credentials.',inputSchema:z.strictObject({repository:z.string().max(200),issue:z.string().max(20),comment:z.string().max(20),source_updated_at:z.string().max(20),candidate_sha:z.string().length(40),subject_key:z.string().max(128).optional(),supersedes_id:z.string().max(64).optional(),author_id:z.string().max(128).optional(),author_signature_envelope:z.strictObject({payload:rawPayloadObjectSchema,author_signature:z.string().length(128)}).optional(),author_signature_envelope_json:z.string().max(65536).optional(),records:z.array(z.strictObject({kind:z.enum(['DECISION','FAILURE','SUPERSESSION','NEXT_ACTION']),text:z.string().min(1).max(2000)})).min(1).max(16)}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    assertNormativeIngressValue(args);
    const captureEnv=resolveStrictEnvelope(args.author_signature_envelope,args.author_signature_envelope_json,'author_signature_envelope');
    let verifiedAuthor=null;
    if(captureEnv){
      const verifier=activeMemoryAuthorityVerifier();
      if(!verifier) throw new Error('TRUST_BUNDLE_UNAVAILABLE');
      verifiedAuthor=verifier.verifyAgentCaptureSignature(captureEnv,args);
    }
    const result=captureHandback(args,{stateDirectory:defaultStateDirectory(),allowedRepositories:allowedMemoryRepositories(),verifiedAuthor});
    return output(result,'Handback '+result.candidate.id+': '+(result.created?'captured':'reused')+'; PENDING_HUMAN_REVIEW; source unverified; canonical memory unchanged.');
  }));

  server.registerTool('second_brain_memory_recall',{title:'Second Brain Institutional & Episodic Memory Recall',description:'Search repo-scoped approved Git memory and the rebuildable local episodic index. Rebuilding canonical Git memory requires an Ed25519 public trust bundle (zero optional verification bypass). Caller-asserted APPROVED_CANONICAL on episodes is denied.',inputSchema:z.strictObject({repository:z.string().max(200),query:z.string().min(1).max(500),repo_path:z.string().max(500).optional(),rebuild_from_git:z.boolean().default(false),ingest_episode:z.strictObject({record_id:z.string().max(64).optional(),subject_key:z.string().max(128).optional(),kind:z.string().max(64).optional(),title:z.string().min(1).max(400),body:z.string().min(1).max(8000),trust_tier:z.enum(['VERIFIED_EPISODE','UNVERIFIED_EPISODE','AUTOMATED_NOISE']).default('UNVERIFIED_EPISODE'),source_kind:z.string().max(64).default('session_summary'),candidate_sha:z.string().length(40),origin_ref:z.string().max(500).optional(),created_at:z.string().max(40).optional()}).optional(),limit:z.number().int().min(1).max(32).default(8),include_superseded:z.boolean().default(false),after:z.string().max(40).optional(),before:z.string().max(40).optional(),max_excerpt_chars:z.number().int().min(80).max(2000).default(600)}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    const allowedRepositories=allowedMemoryRepositories();
    const stateDirectory=defaultStateDirectory();
    const authorityVerifier=activeMemoryAuthorityVerifier();
    let rebuild=null;
    if(args.rebuild_from_git&&args.repo_path){
      rebuild=rebuildFromGitMemory(args.repo_path,{repository:args.repository,authorityVerifier,allowedRepositories,stateDirectory});
    }
    let ingested=null;
    if(args.ingest_episode){
      ingested=ingestEpisode({...args.ingest_episode,repository:args.repository},{stateDirectory,allowedRepositories});
    }
    const search=searchEpisodicMemory(args.query,{repository:args.repository,allowedRepositories,stateDirectory,limit:args.limit,includeSuperseded:args.include_superseded,after:args.after,before:args.before,maxExcerptChars:args.max_excerpt_chars});
    return output({rebuild,ingested,search},`Memory recall (${search.repository}): ${search.hit_count} hit(s); authoritative_git_outranks_memory=true.`);
  }));

  server.registerTool('second_brain_memory_reconstruct',{title:'Second Brain Fresh-Session Memory Reconstruction',description:'Reconstruct a fresh engineering session from Ed25519-verified Git memory and authority-derived obligations (verbatim pinned constitutional rules, signed mission record, live Git HEAD, and complete untruncated blockers). Fails closed when trust bundle is missing or mandatory obligations exceed budget.',inputSchema:z.strictObject({repository:z.string().max(200),repo_path:z.string().min(1).max(500),query:z.string().max(500).default(''),max_bytes:z.number().int().min(512).max(262144).default(12288),include_episodic:z.boolean().default(true),rebuild_index:z.boolean().default(true),mission_envelope:z.strictObject({payload:rawPayloadObjectSchema,issuer_signature:z.string().length(128)}).optional(),mission_envelope_json:z.string().max(65536).optional(),caller_obligations:z.strictObject({authority_rules:z.array(z.string().min(1)).max(32).optional(),mission_state:z.string().min(1).max(1000).optional(),source_sha:z.string().length(40).optional(),safety_constraints:z.array(z.string().min(1)).max(32).optional(),open_blockers:z.array(z.string().min(1)).max(64).optional(),acceptance_obligations:z.array(z.string().min(1)).max(64).optional(),evidence_links:z.array(z.string().min(1)).max(64).optional()}).optional(),operator_preferences:z.record(z.string(),z.string().max(200)).optional()}),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    assertNormativeIngressValue(args);
    const missionEnvelope=resolveStrictEnvelope(args.mission_envelope,args.mission_envelope_json,'mission_envelope');
    const authorityVerifier=activeMemoryAuthorityVerifier();
    const r=reconstructFreshSessionContext({repoRoot:args.repo_path,repository:args.repository,authorityVerifier,missionEnvelope,allowedRepositories:allowedMemoryRepositories(),stateDirectory:defaultStateDirectory(),query:args.query,callerSuppliedObligations:args.caller_obligations||null,maxBytes:args.max_bytes,includeEpisodic:args.include_episodic,rebuildIndex:args.rebuild_index,operatorPreferences:args.operator_preferences||null});
    return output(r,`Reconstructed ${r.repository}: approved=${r.approved_records_loaded}, trust_mode=${r.trust_mode}, obligations_authority_verified=${r.manifest.obligations_authority_verified}.`);
  }));

  server.registerTool('second_brain_memory_promote',{title:'Second Brain Authorized Atomic Git Memory Promotion',description:'Atomically promote a server-stored handback candidate into an immutable Git tree via `git update-ref --stdin` CAS using public-key Ed25519 verification of AuthorityIssuer signature, Independent Reviewer countersignature, SourceAttester signature, replay nonce, and (st_dev, st_ino) custody.',inputSchema:z.strictObject({candidate_id:z.string().regex(/^handback-[a-f0-9]{32}$/),repository:z.string().max(200),repo_path:z.string().min(1).max(500),expected_base_sha:z.string().length(40),target_subdir:z.enum(['memory','memory/institutional']).default('memory'),grant_envelope:z.strictObject({payload:rawPayloadObjectSchema,issuer_signature:z.string().length(128),reviewer_signature:z.string().length(128)}).optional(),grant_envelope_json:z.string().max(65536).optional(),attestation_envelope:z.strictObject({payload:rawPayloadObjectSchema,attester_signature:z.string().length(128)}).optional(),attestation_envelope_json:z.string().max(65536).optional()}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}},toolHandler(async args=>{
    assertNormativeIngressValue(args);
    const grantEnvelope=resolveStrictEnvelope(args.grant_envelope,args.grant_envelope_json,'grant_envelope',{required:true});
    const attestationEnvelope=resolveStrictEnvelope(args.attestation_envelope,args.attestation_envelope_json,'attestation_envelope',{required:true});
    const authorityVerifier=activeMemoryAuthorityVerifier();
    if(!authorityVerifier) throw new Error('TRUST_BUNDLE_UNAVAILABLE');
    const storedCandidate=loadStoredHandbackCandidate(args.candidate_id,{stateDirectory:defaultStateDirectory()});
    if(storedCandidate.source.repository!==args.repository.toLowerCase()) throw new Error('CANDIDATE_REPOSITORY_MISMATCH');
    const r=promoteMemoryCandidate(storedCandidate,{repoRoot:args.repo_path,allowedRepositories:allowedMemoryRepositories(),expectedBaseSha:args.expected_base_sha,grantEnvelope,attestationEnvelope,authorityVerifier,targetSubdir:args.target_subdir});
    return output(r,r.promoted?`Promoted ${r.record.id} atomically at commit ${r.commit_sha} (trust_mode=${r.trust_mode}).`:`Promotion blocked: ${r.status}.`);
  }));

  server.registerTool('second_brain_memory_recover',{title:'Second Brain Authorized Transaction-Scoped Memory Recovery',description:'Recover abandoned locks or path-scoped canonical files after an interrupted promotion without touching unrelated engineering work. Requires an independently dual-signed Ed25519 recovery grant bound to exact tx_id and pre/post SHAs.',inputSchema:z.strictObject({repository:z.string().max(200),repo_path:z.string().min(1).max(500),expected_pre_sha:z.string().length(40),expected_post_sha:z.string().length(40),expected_tx_id:z.string().min(8).max(128).optional(),target_subdir:z.enum(['memory','memory/institutional']).default('memory'),recovery_grant_envelope:z.strictObject({payload:rawPayloadObjectSchema,issuer_signature:z.string().length(128),reviewer_signature:z.string().length(128)}).optional(),recovery_grant_envelope_json:z.string().max(65536).optional()}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}},toolHandler(async args=>{
    assertNormativeIngressValue(args);
    const recoveryGrantEnvelope=resolveStrictEnvelope(args.recovery_grant_envelope,args.recovery_grant_envelope_json,'recovery_grant_envelope',{required:true});
    const authorityVerifier=activeMemoryAuthorityVerifier();
    const r=recoverMemoryPromotion(args.repo_path,{repository:args.repository,authorityVerifier,recoveryGrantEnvelope,expectedPreSha:args.expected_pre_sha,expectedPostSha:args.expected_post_sha,expectedTxId:args.expected_tx_id||null,targetSubdir:args.target_subdir});
    return output(r,`Memory recovery (${args.repository}): resolution=${r.resolution}, observed_head=${r.observed_head}, unrelated_worktree_untouched=true.`);
  }));

  server.registerTool('second_brain_experience_distill',{title:'Second Brain Session Experience Distillation',description:'Evaluate bounded session observations against known lessons and emit review-only lesson proposals or an explicit NO_LESSON_EXTRACTED receipt. Never mutates canonical memory or doctrine and blocks recursive distillation.',inputSchema:z.strictObject({session_id:z.string().min(1).max(128),mission_id:z.string().min(1).max(128),repository:z.string().min(1).max(200),observed_sha:z.string().length(40),author_id:z.string().min(1).max(128),source_kind:z.string().max(64).default('engineering_session'),distillation_depth:z.number().int().min(0).max(4).default(0),known_lesson_fingerprints:z.array(z.string().max(64)).max(256).default([]),max_proposals:z.number().int().min(1).max(8).default(8),observations:z.array(z.strictObject({failure_signature:z.string().min(1).max(500),root_cause:z.string().min(1).max(2000),applicability:z.string().max(1000).optional(),counterexample:z.string().max(1000).optional(),proposed_guidance:z.string().min(1).max(2000),discriminating_test_name:z.string().min(1).max(200),target_skill_name:z.string().max(128).optional(),target_path:z.string().max(300).optional(),evidence_refs:z.array(z.string().max(300)).max(16).optional()})).max(32)}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    const r=distillSessionExperience(args,{stateDirectory:defaultStateDirectory()});
    return output(r,`Experience distillation ${r.receipt.receipt_id}: outcome=${r.receipt.outcome}, proposals=${r.receipt.proposals_emitted}, canonical_memory_mutated=false.`);
  }));

  server.registerTool('second_brain_skill_propose',{title:'Second Brain Governed Skill Diff Proposal',description:'Create a review-only, read-verified, delta-security-scanned skill improvement diff proposal with explicit rollback pin. Refuses autonomous deletion, unread patches, security regressions, and canonical Arsenal mutation.',inputSchema:z.strictObject({skill_id:z.string().min(2).max(64),baseline_path:z.string().min(1).max(300),baseline_commit_sha:z.string().length(40),baseline_blob_sha:z.string().length(40),baseline_sha256:z.string().length(64),baseline_content:z.string().min(1).max(131072),proposed_content:z.string().min(1).max(131072),read_verified_sha256:z.string().length(64),author_id:z.string().min(1).max(128),mission_id:z.string().min(1).max(128),observed_sha:z.string().length(40),rationale:z.string().min(1).max(2000),discriminating_test_name:z.string().min(1).max(200),operation:z.enum(['PATCH','DELETE']).default('PATCH')}),annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    const r=proposeSkillDiff(args,{stateDirectory:defaultStateDirectory()});
    return output(r,`Skill proposal ${r.proposal_id}: PROPOSED_REVIEW_ONLY_NOT_ADOPTED; canonical_arsenal_mutated=false.`);
  }));

  server.registerTool('second_brain_context_compact',{title:'Second Brain Context Compactor (Non-Authoritative Caller Mode)',description:'Deterministically compact caller-supplied non-canonical episodic items. Refuses caller-asserted APPROVED_CANONICAL trust labels and marks caller-supplied obligations as CALLER_SUPPLIED_UNVERIFIED (never authority-verified). Use second_brain_memory_reconstruct for authority-derived obligations.',inputSchema:z.strictObject({max_bytes:z.number().int().min(512).max(262144).default(12288),excerpt_max_chars:z.number().int().min(80).max(2000).default(420),obligations:z.strictObject({authority_rules:z.array(z.string().min(1)).min(1).max(32),mission_state:z.string().min(1).max(1000),source_sha:z.string().length(40),safety_constraints:z.array(z.string().min(1)).min(1).max(32),open_blockers:z.array(z.string().min(1)).max(32),evidence_links:z.array(z.string().min(1)).max(32)}),items:z.array(z.strictObject({id:z.string().max(128),title:z.string().max(400).optional(),body:z.string().max(16000),trust_tier:z.enum(['VERIFIED_EPISODE','UNVERIFIED_EPISODE','AUTOMATED_NOISE']).default('UNVERIFIED_EPISODE'),status:z.enum(['ACTIVE','SUPERSEDED','REVOKED','ARCHIVED']).default('ACTIVE'),candidate_sha:z.string().max(40).optional(),origin_ref:z.string().max(500).optional(),score:z.number().optional()})).max(128),operator_preferences:z.record(z.string(),z.string().max(200)).optional()}),annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}},toolHandler(async args=>{
    const r=compactEngineeringContext({obligations:args.obligations,obligationsProvenance:'CALLER_SUPPLIED_UNVERIFIED',items:args.items,maxBytes:args.max_bytes,excerptMaxChars:args.excerpt_max_chars,operatorPreferences:args.operator_preferences||null});
    return output(r,`Compacted context: ${r.manifest.metrics.raw_bytes} -> ${r.manifest.metrics.compacted_bytes} bytes; obligations_authority_verified=false (CALLER_SUPPLIED_UNVERIFIED).`);
  }));

  return server;
}

export {createHarnessServer};

function secureEqual(a,b){const aa=Buffer.from(a||''),bb=Buffer.from(b||'');return aa.length===bb.length&&crypto.timingSafeEqual(aa,bb);}
function isLoopback(host){return ['127.0.0.1','localhost','::1'].includes(host);}
function remoteHostAllowed(req){
  const allowed=(process.env.PSB_MCP_ALLOWED_HOSTS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);
  if(!allowed.length) return false;
  try{return allowed.includes(new URL(`http://${req.headers.host||''}`).hostname.toLowerCase());}catch{return false;}
}
function authorize(req,res){
  const token=process.env.PSB_MCP_BEARER_TOKEN;
  if(!token) return true;
  const header=req.headers.authorization||'',provided=header.startsWith('Bearer ')?header.slice(7):'';
  if(secureEqual(provided,token)) return true;
  res.writeHead(401,{'content-type':'application/json','www-authenticate':'Bearer'});res.end(JSON.stringify({error:'unauthorized'}));return false;
}
function requireServerSecurity(mode,host){
  if(!process.env.PSB_HARNESS_SESSION_KEY&&process.env.PSB_MCP_INSECURE_DEV!=='1') throw new Error('PSB_HARNESS_SESSION_KEY is required; use PSB_MCP_INSECURE_DEV=1 only for disposable local development');
  if(mode==='http'&&!isLoopback(host)&&!process.env.PSB_MCP_BEARER_TOKEN) throw new Error('Remote HTTP bind requires PSB_MCP_BEARER_TOKEN or an OAuth/auth gateway in front of this process');
  if(mode==='http'&&!isLoopback(host)&&!(process.env.PSB_MCP_ALLOWED_HOSTS||'').trim()) throw new Error('Remote HTTP bind requires PSB_MCP_ALLOWED_HOSTS');
}
async function startHttp(){
  const host=process.env.PSB_MCP_BIND_HOST||'127.0.0.1',port=Number(process.env.PORT||process.env.PSB_MCP_PORT||4318);requireServerSecurity('http',host);
  const mcpHandler=toNodeHandler(createMcpHandler(()=>createHarnessServer()));
  const validateLocalHost=localhostHostValidation(),validateLocalOrigin=localhostOriginValidation();
  const server=http.createServer((req,res)=>{
    const pathname=(()=>{try{return new URL(req.url||'/','http://localhost').pathname;}catch{return '/';}})();
    if(pathname==='/health'&&req.method==='GET'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({status:'ok',service:'project-second-brain-cognition-harness',state_dir:defaultStateDirectory()}));return;}
    if(pathname!=='/mcp'){res.writeHead(404,{'content-type':'application/json'});res.end(JSON.stringify({error:'not found'}));return;}
    if(isLoopback(host)){if(!validateLocalHost(req,res)||!validateLocalOrigin(req,res)) return;}else if(!remoteHostAllowed(req)){res.writeHead(421,{'content-type':'application/json'});res.end(JSON.stringify({error:'host not allowed'}));return;}
    if(!authorize(req,res)) return;
    void mcpHandler(req,res);
  });
  server.listen(port,host,()=>console.error(`Project Second Brain MCP listening on http://${host}:${port}/mcp`));
  const shutdown=()=>server.close(()=>process.exit(0));process.on('SIGINT',shutdown);process.on('SIGTERM',shutdown);
}

const isDirectEntry=Boolean(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url));
if(isDirectEntry){
  const stdio=process.argv.includes('--stdio');
  requireServerSecurity(stdio?'stdio':'http',process.env.PSB_MCP_BIND_HOST||'127.0.0.1');
  if(stdio){void serveStdio(()=>createHarnessServer());console.error('Project Second Brain MCP running on stdio');}
  else {void startHttp();}
}
