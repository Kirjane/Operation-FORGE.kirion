import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {detectSecrets,detectInvisibleUnicode,scanThreats}=require('../lib/threat-scanner.js');

// Intake is deliberately not a source verifier or an authority promotion path.
const repoPattern=/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const subjectPattern=/^[a-z0-9][a-z0-9._:/-]{1,127}$/;
const recordIdPattern=/^(?:mem|handback)-[a-f0-9]{16,32}$/;
const actorPattern=/^[A-Za-z0-9][A-Za-z0-9._:@-]{1,127}$/;
const candidateIdPattern=/^handback-[a-f0-9]{32}$/;
const kinds=new Set(['DECISION','FAILURE','SUPERSESSION','NEXT_ACTION']);
const digest=value=>crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');

function validId(value){return typeof value==='string'&&/^[1-9][0-9]{0,19}$/.test(value);}

function boundedText(value){
  if(typeof value!=='string'||!value.trim()||value.length>2000||value.includes('\0')) throw new Error('invalid record text');
  if(detectInvisibleUnicode(value).length>0) throw new Error('invisible unicode character rejected in memory candidate');
  if(detectSecrets(value).length>0) throw new Error('possible credential in memory candidate');
  return value.trim();
}

export function computeCandidatePayloadHash(candidate){
  if(!candidate||typeof candidate!=='object') throw new Error('invalid candidate object');
  const {payload_sha256,...body}=candidate;
  return digest(body);
}

export function buildHandbackCandidate(input,allowedRepositories,{authenticatedActorId=null}={}){
  const {repository,issue,comment,source_updated_at,candidate_sha,records,subject_key,supersedes_id,author_id}=input;
  if(typeof repository!=='string'||!repoPattern.test(repository)||repository.split('/').some(p=>p==='.'||p==='..')) throw new Error('invalid repository');
  const repo=repository.toLowerCase();
  if(!Array.isArray(allowedRepositories)||!allowedRepositories.some(r=>typeof r==='string'&&r.toLowerCase()===repo)) throw new Error('repository not allowed for memory capture');
  if(!validId(issue)||!validId(comment)) throw new Error('invalid issue or comment id');
  if(typeof source_updated_at!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(source_updated_at)||!Number.isFinite(Date.parse(source_updated_at))||new Date(source_updated_at).toISOString()!==source_updated_at.replace('Z','.000Z')) throw new Error('invalid source revision timestamp');
  if(typeof candidate_sha!=='string'||!/^[a-f0-9]{40}$/.test(candidate_sha)||/^0+$/.test(candidate_sha)) throw new Error('invalid candidate SHA');
  if(!Array.isArray(records)||!records.length||records.length>16) throw new Error('record count must be 1..16');
  if(subject_key!==undefined&&(typeof subject_key!=='string'||!subjectPattern.test(subject_key))) throw new Error('invalid subject_key');
  if(supersedes_id!==undefined&&(typeof supersedes_id!=='string'||!recordIdPattern.test(supersedes_id))) throw new Error('invalid supersedes_id');

  // FEI-NX-01: When an authenticated server actor is present, bind author_id immutably from it
  // and refuse any attempt by a caller to substitute a different author_id.
  let boundAuthor=author_id;
  if(authenticatedActorId!==null&&authenticatedActorId!==undefined){
    if(typeof authenticatedActorId!=='string'||!actorPattern.test(authenticatedActorId.trim())) throw new Error('invalid authenticated actor');
    if(author_id!==undefined&&author_id.trim().toLowerCase()!==authenticatedActorId.trim().toLowerCase()){
      throw new Error('AUTHOR_SUBSTITUTION_DENIED: caller author_id does not match authenticated actor');
    }
    boundAuthor=authenticatedActorId.trim();
  }else if(boundAuthor!==undefined&&(typeof boundAuthor!=='string'||!actorPattern.test(boundAuthor))){
    throw new Error('invalid author_id');
  }

  const threatFindings=new Set();
  const normalized=records.map(r=>{
    if(!r||!kinds.has(r.kind)) throw new Error('invalid record kind');
    const cleanText=boundedText(r.text);
    const threats=scanThreats(cleanText,'strict');
    for(const t of threats) threatFindings.add(t);
    return {
      kind:r.kind,
      text:cleanText,
      certainty:'REPORTED_UNVERIFIED',
      ...(threats.length?{threat_findings:threats}:{})
    };
  });
  const source={repository:repo,issue,comment,updated_at:source_updated_at,url:'https://github.com/'+repo+'/issues/'+issue+'#issuecomment-'+comment};
  const id='handback-'+digest(source).slice(0,32);
  const allThreats=[...threatFindings].sort();
  const payload={
    version:1,
    id,
    source,
    candidate_sha,
    ...(subject_key?{subject_key}:{}),
    ...(supersedes_id?{supersedes_id}:{}),
    ...(boundAuthor?{author_id:boundAuthor,author_bound_by_server:Boolean(authenticatedActorId)}:{}),
    records:normalized,
    review_status:'PENDING_HUMAN_REVIEW',
    ...(allThreats.length?{quarantined:true,threat_findings:allThreats}:{quarantined:false,threat_findings:[]}),
    source_verified:false,
    canonical_memory_mutated:false
  };
  return {...payload,payload_sha256:digest(payload)};
}

export function captureHandback(input,{stateDirectory,allowedRepositories,authenticatedActorId=null}){
  const candidate=buildHandbackCandidate(input,allowedRepositories,{authenticatedActorId});
  const dir=path.resolve(stateDirectory,'handback-candidates');
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const file=path.join(dir,candidate.id+'.json');
  const tmp=path.join(dir,'.'+candidate.id+'.'+crypto.randomUUID()+'.tmp');
  fs.writeFileSync(tmp,JSON.stringify(candidate,null,2)+'\n',{flag:'wx',mode:0o600});
  try{
    try{fs.linkSync(tmp,file);return {created:true,candidate};}
    catch(err){
      if(err.code!=='EEXIST') throw err;
      const existing=JSON.parse(fs.readFileSync(file,'utf8'));
      if(JSON.stringify(existing)!==JSON.stringify(candidate)) throw new Error('source revision already captured with different content; review conflict');
      return {created:false,candidate:existing};
    }
  }finally{fs.unlinkSync(tmp);}
}

export function loadStoredHandbackCandidate(candidateId,{stateDirectory}){
  if(typeof candidateId!=='string'||!candidateIdPattern.test(candidateId)){
    throw new Error('INVALID_CANDIDATE_ID');
  }
  const dir=path.resolve(stateDirectory,'handback-candidates');
  const file=path.join(dir,candidateId+'.json');
  if(!fs.existsSync(file)) throw new Error(`UNKNOWN_HANDBACK_CANDIDATE: ${candidateId}`);
  const st=fs.lstatSync(file);
  if(!st.isFile()||st.isSymbolicLink()) throw new Error('CANDIDATE_FILE_CUSTODY_INVALID');
  const candidate=JSON.parse(fs.readFileSync(file,'utf8'));
  if(candidate.id!==candidateId) throw new Error('CANDIDATE_ID_MISMATCH');
  const recomputed=computeCandidatePayloadHash(candidate);
  if(recomputed!==candidate.payload_sha256){
    throw new Error('CANDIDATE_PAYLOAD_TAMPERED');
  }
  // Stored staging candidates are NEVER trusted as source_verified or canonically promoted.
  if(candidate.source_verified!==false||candidate.canonical_memory_mutated!==false){
    throw new Error('CANDIDATE_STATE_FORGERY_DETECTED');
  }
  return candidate;
}

export function buildCaptureFailureReceipt(input,error){
  return {
    version:1,
    captured:false,
    continuity_claimed:false,
    visible_failure:true,
    repository:typeof input?.repository==='string'?input.repository.toLowerCase():null,
    issue:typeof input?.issue==='string'?input.issue:null,
    comment:typeof input?.comment==='string'?input.comment:null,
    candidate_sha:typeof input?.candidate_sha==='string'?input.candidate_sha:null,
    error:error instanceof Error?error.message:String(error),
    recorded_at:new Date().toISOString()
  };
}
