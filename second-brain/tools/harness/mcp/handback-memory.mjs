import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// Intake is deliberately not a source verifier or an authority promotion path.
const repoPattern=/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const kinds=new Set(['DECISION','FAILURE','SUPERSESSION','NEXT_ACTION']);
const digest=value=>crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');
function validId(value){return typeof value==='string'&&/^[1-9][0-9]{0,19}$/.test(value);}
function boundedText(value){
  if(typeof value!=='string'||!value.trim()||value.length>2000||value.includes('\0')) throw new Error('invalid record text');
  if(/-----BEGIN [^-]*PRIVATE KEY-----|github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9_]+|sk-(?:proj-)?[A-Za-z0-9_-]{16,}/i.test(value)) throw new Error('possible credential in memory candidate');
  return value.trim();
}
export function buildHandbackCandidate(input,allowedRepositories){
  const {repository,issue,comment,source_updated_at,candidate_sha,records}=input;
  if(typeof repository!=='string'||!repoPattern.test(repository)||repository.split('/').some(p=>p==='.'||p==='..')) throw new Error('invalid repository');
  const repo=repository.toLowerCase();
  if(!Array.isArray(allowedRepositories)||!allowedRepositories.some(r=>typeof r==='string'&&r.toLowerCase()===repo)) throw new Error('repository not allowed for memory capture');
  if(!validId(issue)||!validId(comment)) throw new Error('invalid issue or comment id');
  if(typeof source_updated_at!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(source_updated_at)||!Number.isFinite(Date.parse(source_updated_at))||new Date(source_updated_at).toISOString()!==source_updated_at.replace('Z','.000Z')) throw new Error('invalid source revision timestamp');
  if(typeof candidate_sha!=='string'||! /^[a-f0-9]{40}$/.test(candidate_sha)||/^0+$/.test(candidate_sha)) throw new Error('invalid candidate SHA');
  if(!Array.isArray(records)||!records.length||records.length>16) throw new Error('record count must be 1..16');
  const normalized=records.map(r=>{
    if(!r||!kinds.has(r.kind)) throw new Error('invalid record kind');
    return {kind:r.kind,text:boundedText(r.text),certainty:'REPORTED_UNVERIFIED'};
  });
  const source={repository:repo,issue,comment,updated_at:source_updated_at,url:'https://github.com/'+repo+'/issues/'+issue+'#issuecomment-'+comment};
  const id='handback-'+digest(source).slice(0,32);
  const payload={version:1,id,source,candidate_sha,records:normalized,review_status:'PENDING_HUMAN_REVIEW',source_verified:false,canonical_memory_mutated:false};
  return {...payload,payload_sha256:digest(payload)};
}
export function captureHandback(input,{stateDirectory,allowedRepositories}){
  const candidate=buildHandbackCandidate(input,allowedRepositories);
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
