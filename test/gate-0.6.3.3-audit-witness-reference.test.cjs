"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto");
const Ajv=require("ajv/dist/2020"),formats=require("ajv-formats");
const jcs=require("canonicalize"),jcs2=require("json-canonicalize").canonicalize;
const {canonical:legacyCanonical}=require("../src/ml-governance.js");
const witnessSchema=require("../schemas/gate-0.6.3.3/trust-witness-v1.schema.json");
const ajv=new Ajv({allErrors:true,strict:false,validateFormats:true});formats(ajv);
const validator=k=>ajv.compile({$schema:witnessSchema.$schema,$defs:witnessSchema.$defs,$ref:"#/$defs/"+k});
const manifestCheck=validator("manifest"),receiptCheck=validator("receipt");
const hash=s=>crypto.createHash("sha256").update(s,"utf8").digest("hex");
const digest=o=>hash(jcs(o));
const id=n=>n.repeat(8)+"-"+n.repeat(4)+"-4"+n.repeat(3)+"-8"+n.repeat(3)+"-"+n.repeat(12);
const cluster=id("1"),tenant=id("2"),bu=id("3"),stream=id("4");
const at="2026-11-30T17:00:05.000000Z",until="2026-11-30T17:00:25.000000Z";
const start="2026-11-30T17:00:00.000000Z",end="2026-12-01T00:00:00.000000Z";
const nonce=Buffer.alloc(32,19).toString("base64url");
const sameKeys=(o,keys)=>o&&typeof o==="object"&&!Array.isArray(o)&&JSON.stringify(Object.keys(o).sort())===JSON.stringify([...keys].sort());
const hex=s=>typeof s==="string"&&s.length===64&&!/[^a-f0-9]/.test(s);
const seq=n=>Number.isSafeInteger(n)&&n>0;
function legacyRecord(sequence,previousHash,payload){
 const descriptor={sequence,tenantId:tenant,businessUnitId:bu,eventType:"candidate.registered",payload,actorId:"synthetic-principal",previousHash};
 return {...descriptor,eventHash:hash(legacyCanonical(descriptor))};
}
function legacyHead(rows){
 let previousHash="GENESIS";
 for(let i=0;i<rows.length;i++){
  const {eventHash,...d}=rows[i];
  if(!sameKeys(d,["sequence","tenantId","businessUnitId","eventType","payload","actorId","previousHash"])||d.sequence!==i+1||d.tenantId!==tenant||d.businessUnitId!==bu||d.previousHash!==previousHash||eventHash!==hash(legacyCanonical(d)))return null;
  previousHash=eventHash;
 }
 return {sequence:rows.length,hash:previousHash};
}
const anchorKeys=["schema","cluster_id","tenant_id","business_unit_id","stream_id","legacy_sequence","legacy_head_sha256"];
const chainKeys=["schema","cluster_id","tenant_id","business_unit_id","stream_id","sequence","previous_event_sha256","transition_sha256","event_payload_sha256","manifest_sha256","event_id"];
function nextRecord(anchor,prior,eventId,payload,manifest){
 const d={schema:"cephas.powerops.audit-chain-candidate.v3",cluster_id:anchor.cluster_id,tenant_id:anchor.tenant_id,business_unit_id:anchor.business_unit_id,stream_id:anchor.stream_id,sequence:prior.sequence+1,previous_event_sha256:prior.hash,transition_sha256:digest(anchor),event_payload_sha256:digest(payload),manifest_sha256:digest(manifest),event_id:eventId};
 return {descriptor:d,event_sha256:hash("CEPHAS-POWEROPS-AUDIT-CHAIN-CANDIDATE-V3\0"+jcs(d)),payload,manifest};
}
// Pure fixture verifier. The expected anchor and final checkpoint must originate
// in independently verified protected evidence, not the supplied event list.
function continuity(rows,anchor,expectedAnchorDigest,records,expectedHead){
 const h=legacyHead(rows);
 if(!h||!sameKeys(anchor,anchorKeys)||anchor.schema!=="cephas.powerops.audit-transition-candidate.v1"||anchor.cluster_id!==cluster||anchor.tenant_id!==tenant||anchor.business_unit_id!==bu||anchor.stream_id!==stream||!seq(anchor.legacy_sequence)||!hex(anchor.legacy_head_sha256)||h.sequence!==anchor.legacy_sequence||h.hash!==anchor.legacy_head_sha256||digest(anchor)!==expectedAnchorDigest)return false;
 let prior=h;const seen=new Set();
 for(const r of records){
  const d=r.descriptor;
  if(!sameKeys(d,chainKeys)||d.schema!=="cephas.powerops.audit-chain-candidate.v3"||d.cluster_id!==cluster||d.tenant_id!==tenant||d.business_unit_id!==bu||d.stream_id!==stream||!seq(d.sequence)||d.sequence!==prior.sequence+1||d.previous_event_sha256!==prior.hash||d.transition_sha256!==expectedAnchorDigest||d.event_payload_sha256!==digest(r.payload)||d.manifest_sha256!==digest(r.manifest)||typeof d.event_id!=="string"||seen.has(d.event_id)||r.event_sha256!==hash("CEPHAS-POWEROPS-AUDIT-CHAIN-CANDIDATE-V3\0"+jcs(d)))return false;
  seen.add(d.event_id);prior={sequence:d.sequence,hash:r.event_sha256};
 }
 return prior.sequence===expectedHead.sequence&&prior.hash===expectedHead.hash;
}
test("candidate continuation preserves legacy preimage and rejects rollback, fork and substitution",()=>{
 const first=legacyRecord(1,"GENESIS",{candidate:"synthetic-a"}),second=legacyRecord(2,first.eventHash,{candidate:"synthetic-b"});
 const rows=[first,second],h=legacyHead(rows);
 assert.deepEqual(h,{sequence:2,hash:second.eventHash});
 const anchor={schema:"cephas.powerops.audit-transition-candidate.v1",cluster_id:cluster,tenant_id:tenant,business_unit_id:bu,stream_id:stream,legacy_sequence:h.sequence,legacy_head_sha256:h.hash};
 const a=digest(anchor);assert.equal(jcs(anchor),jcs2(anchor));
 const r1=nextRecord(anchor,h,id("5"),{event:"synthetic-created"},{version:2}),r2=nextRecord(anchor,{sequence:3,hash:r1.event_sha256},id("6"),{event:"synthetic-retired"},{version:2});
 const final={sequence:4,hash:r2.event_sha256};
 assert.equal(jcs(r1.descriptor),jcs2(r1.descriptor));
 assert.equal(continuity(rows,anchor,a,[r1,r2],final),true);
 for(const records of [[],[r1],[r2,r1],[r1,r1],[{...r1,payload:{event:"changed"}},r2],[{...r1,manifest:{version:1}},r2]])assert.equal(continuity(rows,anchor,a,records,final),false);
 assert.equal(continuity([first],anchor,a,[r1,r2],final),false);
 assert.equal(continuity(rows,{...anchor,stream_id:id("7")},a,[r1,r2],final),false);
 const fork=nextRecord(anchor,h,id("7"),{event:"fork"},{version:2});
 assert.equal(continuity(rows,anchor,a,[fork,r2],final),false);
});
const root=crypto.generateKeyPairSync("ed25519"),witness=crypto.generateKeyPairSync("ed25519"),broker=crypto.generateKeyPairSync("ed25519");
const publicBytes=k=>k.export({type:"spki",format:"der"}).subarray(-32).toString("base64url");
const manifestDomain="CEPHAS-POWEROPS-BROKER-TRUST-MANIFEST-V1\0",receiptDomain="CEPHAS-POWEROPS-TRUST-WITNESS-READ-V1\0";
function signed(body,key,domain){return {...body,signature_base64url:crypto.sign(null,Buffer.from(domain+jcs(body),"utf8"),key).toString("base64url")};}
function signatureValid(o,key,domain){
 const {signature_base64url,...body}=o;
 const bytes=Buffer.from(signature_base64url,"base64url");
 return bytes.length===64&&bytes.toString("base64url")===signature_base64url&&crypto.verify(null,Buffer.from(domain+jcs(body),"utf8"),key,bytes);
}
const key={key_id:"broker-1",public_key_base64url:publicBytes(broker.publicKey),not_before:start,not_after:end,status:"active"};
function makeManifest(generation,previous,keys=[key]){
 return signed({schema:"cephas.powerops.broker-trust-manifest.v1",cluster_id:cluster,generation,previous_manifest_sha256:previous,issued_at:start,not_before:start,not_after:end,root_key_id:"root-1",broker_keys:keys},root.privateKey,manifestDomain);
}
function manifestValid(m){
 if(!manifestCheck(m)||m.cluster_id!==cluster||m.root_key_id!=="root-1"||!signatureValid(m,root.publicKey,manifestDomain)||!(m.issued_at<=at&&m.not_before<=at&&at<m.not_after))return false;
 let prior="";for(const k of m.broker_keys){if(k.key_id<=prior||/[^!-~]/.test(k.key_id)||!(k.not_before<k.not_after))return false;prior=k.key_id;}
 return m.broker_keys.some(k=>k.status==="active"&&k.not_before<=at&&at<k.not_after);
}
// Memory-only reference to atomic CAS transition semantics, not persistence.
function candidateWitness(){
 let head=null;const history=new Map();
 return {head:()=>head&&structuredClone(head),append(expected,manifest){
  if((head===null?expected!==null:!expected||expected.generation!==head.generation||expected.digest!==head.digest)||!manifestValid(manifest))return false;
  const generation=head?head.generation+1:1;
  if(manifest.generation!==generation||manifest.previous_manifest_sha256!==(head?head.digest:null))return false;
  const keys=new Map(manifest.broker_keys.map(k=>[k.key_id,k]));
  for(const [id,k] of history){const next=keys.get(id);if(!next||next.public_key_base64url!==k.public_key_base64url||(k.status==="revoked"&&next.status!=="revoked"))return false;}
  for(const [id,k] of keys)history.set(id,structuredClone(k));
  head={generation,digest:digest(manifest)};return true;
 }};
}
function makeReceipt(h,challenge=nonce,issued=at,expires=until){
 return signed({schema:"cephas.powerops.trust-witness-read.v1",cluster_id:cluster,generation:h.generation,manifest_sha256:h.digest,challenge_base64url:challenge,issued_at:issued,expires_at:expires,witness_key_id:"witness-1"},witness.privateKey,receiptDomain);
}
function admission(m,r,challenge,expectedFloor,now=at){
 if(!manifestValid(m)||!r||!receiptCheck(r)||r.cluster_id!==cluster||r.witness_key_id!=="witness-1"||!signatureValid(r,witness.publicKey,receiptDomain))return false;
 if(!expectedFloor||r.generation!==expectedFloor.generation||r.manifest_sha256!==expectedFloor.digest||r.generation!==m.generation||r.manifest_sha256!==digest(m)||r.challenge_base64url!==challenge)return false;
 const issued=Date.parse(r.issued_at),expires=Date.parse(r.expires_at);
 return r.issued_at<=now&&now<r.expires_at&&m.not_before<=now&&now<m.not_after&&expires>issued&&expires-issued<=30000;
}
test("trust witness candidate CAS rejects stale generations, broken ancestry and revoked-key reuse",()=>{
 const w=candidateWitness(),m1=makeManifest(1,null);
 assert.equal(w.append(null,m1),true);const h1=w.head();
 const replacement={...key,key_id:"broker-2"},revoked={...key,status:"revoked"};
 const m2=makeManifest(2,h1.digest,[revoked,replacement]);
 assert.equal(w.append(h1,m2),true);const h2=w.head();
 assert.equal(w.append(h1,makeManifest(2,h1.digest)),false);
 assert.equal(w.append(h2,makeManifest(4,h2.digest,[revoked,replacement])),false);
 assert.equal(w.append(h2,makeManifest(3,"0".repeat(64),[revoked,replacement])),false);
 assert.equal(w.append(h2,makeManifest(3,h2.digest,[key,replacement])),false);
 assert.equal(w.append(h2,makeManifest(3,h2.digest,[replacement])),false);
 assert.equal(w.append(h2,makeManifest(3,h2.digest,[revoked,replacement,replacement])),false);
 assert.deepEqual(w.head(),h2);
});
test("signed fresh witness read binds exact manifest and independently expected floor",()=>{
 const w=candidateWitness(),m=makeManifest(1,null);assert.equal(w.append(null,m),true);const h=w.head(),r=makeReceipt(h);
 assert.equal(manifestCheck(m),true,JSON.stringify(manifestCheck.errors));assert.equal(receiptCheck(r),true,JSON.stringify(receiptCheck.errors));
 assert.equal(jcs(m),jcs2(m));assert.equal(admission(m,r,nonce,h),true);
 assert.equal(admission(m,null,nonce,h),false);assert.equal(admission(m,r,nonce,null),false);
 assert.equal(admission(m,r,Buffer.alloc(32,20).toString("base64url"),h),false);
 assert.equal(admission(m,r,nonce,h,until),false);
 assert.equal(admission(m,{...r,generation:2},nonce,h),false);
 assert.equal(admission(m,makeReceipt(h,nonce,start,"2026-11-30T17:00:31.000000Z"),nonce,h),false);
 assert.equal(admission(m,r,nonce,{generation:2,digest:"b".repeat(64)}),false);
 assert.equal(admission({...m,root_key_id:"another-root"},r,nonce,h),false);
});
