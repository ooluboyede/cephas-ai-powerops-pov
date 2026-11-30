"use strict";
const test=require("node:test"), assert=require("node:assert/strict"), crypto=require("node:crypto");
const Ajv=require("ajv/dist/2020"), formats=require("ajv-formats"), jcsA=require("canonicalize"), jcsB=require("json-canonicalize").canonicalize;
const wire=require("../schemas/gate-0.6.3.3/broker-v3.schema.json"), v=require("../schemas/gate-0.6.3.3/broker-v3-vector.json"), projection=require("../schemas/gate-0.6.3.3/session-audit-candidate-v3.schema.json");
const legacy=require("../schemas/gate-0.6.3.2/audit-registry-v2.schema.json"), fixtures=require("../schemas/gate-0.6.3.2/fixture-catalog.v1.json");
const ajv=new Ajv({allErrors:true,strict:false,validateFormats:true}); formats(ajv);
const compile=(s,k)=>ajv.compile({$schema:s.$schema,$defs:s.$defs,$ref:"#/$defs/"+k});
const vc=compile(wire,"challenge"), va=compile(wire,"assertion"), vs=compile(projection,"state"), ve=compile(projection,"event");
const valid=(fn,value)=>assert.equal(fn(value),true,JSON.stringify(fn.errors));
const hash=(state,canon=jcsA)=>crypto.createHash("sha256").update(canon(state),"utf8").digest("hex");
const key=crypto.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),Buffer.from(v.public_key_hex,"hex")]),format:"der",type:"spki"});
const pre=(a,canon=jcsA)=>{const {signature_base64url,...body}=a;return Buffer.concat([Buffer.from("CEPHAS-POWEROPS-SESSION-REGISTRATION-V3\0","ascii"),Buffer.from(canon(body),"utf8")])};
const verify=a=>crypto.verify(null,pre(a),key,Buffer.from(a.signature_base64url,"base64url"));
const id=n=>n.repeat(8)+"-"+n.repeat(4)+"-4"+n.repeat(3)+"-8"+n.repeat(3)+"-"+n.repeat(12);
const subject={principal_id:id("5"),login_binding_id:v.assertion.login_binding_id,mapping_version:v.assertion.mapping_version};
const service={principal_id:id("6"),login_binding_id:id("7"),mapping_version:1};
const fields=["database_oid","role_oid","backend_pid","backend_start","login_binding_id","mapping_id","mapping_version","login_epoch","credential_generation","authn_generation","trust_generation","trust_manifest_sha256","broker_key_id","assertion_jti","idp_issuer","idp_jti"];
function active(a) {
  return {schema_token:"cephas.powerops.session-state.v1",session_registration_id:id("8"),cluster_id:a.audience_cluster_id,...Object.fromEntries(fields.map(k=>[k,a[k]])),session_nonce:Buffer.alloc(32,77).toString("base64url"),registered_at:"2026-11-30T17:00:05.000000Z",tenant_id:id("9"),business_unit_id:id("a"),registration_state:"active",retired_at:null,retirement_reason:"not_retired"};
}
const retire=s=>({...s,registration_state:"retired",retired_at:"2026-11-30T17:01:05.000000Z",retirement_reason:"disconnect"});
const efields=["session_registration_id","cluster_id","session_nonce","login_binding_id","mapping_id","mapping_version","assertion_jti","idp_issuer","idp_jti","trust_generation","trust_manifest_sha256","broker_key_id","tenant_id","business_unit_id"];
function project(before,after,actor) {
  const created=before===null;
  return {schema_token:"cephas.powerops.session-audit-candidate.v3",mutation_id:id(created?"b":"c"),operation_id:id("d"),mutation_type:"session_registration."+(created?"created":"retired"),event_type:"identity.session-registration-"+(created?"created":"retired"),actor_kind:created?"authenticated_principal":"provisioned_lifecycle_service",actor_principal_id:actor.principal_id,actor_login_binding_id:actor.login_binding_id,actor_mapping_version:actor.mapping_version,scope_kind:"tenant_business_unit",...Object.fromEntries(efields.map(k=>[k,after[k]])),prior_state_digest:created?null:hash(before),resulting_state_digest:hash(after),prior_status:created?null:before.registration_state,resulting_status:after.registration_state,reason_code:created?"REGISTERED":after.retirement_reason.toUpperCase()};
}
function reconstruct(event,before,after,actor,assertion) {
  if(!ve(event)||!vs(after)||(before!==null&&!vs(before))||!va(assertion)||!verify(assertion))return false;
  if(after.cluster_id!==assertion.audience_cluster_id||fields.some(k=>after[k]!==assertion[k]))return false;
  if(after.session_nonce===assertion.server_challenge||after.session_nonce===assertion.tls_exporter_base64url)return false;
  if(before===null) {
    if(after.registration_state!=="active"||actor.login_binding_id!==after.login_binding_id||actor.mapping_version!==after.mapping_version)return false;
  } else {
    if(before.registration_state!=="active"||after.registration_state!=="retired"||after.retired_at<before.registered_at)return false;
    if(Object.keys(before).some(k=>!["registration_state","retired_at","retirement_reason"].includes(k)&&before[k]!==after[k]))return false;
  }
  return jcsA(event)===jcsA(project(before,after,actor));
}
test("V3 closed contract, trust binding and independently generated signed fixture",()=>{
  valid(vc,v.challenge);valid(va,v.assertion);
  assert.deepEqual(pre(v.assertion),pre(v.assertion,jcsB));assert.equal(pre(v.assertion).length,v.preimage_length);
  assert.equal(crypto.createHash("sha256").update(pre(v.assertion)).digest("hex"),v.preimage_sha256);assert.equal(verify(v.assertion),true);
  for(const k of ["trust_generation","trust_manifest_sha256","database_oid","role_oid","backend_pid","backend_start"])assert.equal(v.challenge[k],v.assertion[k]);
  assert.equal(v.challenge.cluster_id,v.assertion.audience_cluster_id);assert.equal(v.challenge.nonce_base64url,v.assertion.server_challenge);
  for(const patch of [{idp_jti:"a".repeat(15)},{idp_jti:"a".repeat(257)},{idp_jti:"a".repeat(16)+"\n"},{broker_key_id:"a".repeat(129)},{trust_generation:0},{trust_manifest_sha256:"g".repeat(64)}])assert.equal(va({...v.assertion,...patch}),false);
  for(const patch of [{trust_generation:2},{trust_manifest_sha256:"b".repeat(64)},{idp_jti:"a".repeat(16)}])assert.equal(verify({...v.assertion,...patch}),false);
});
test("created and retired state reconstruct with 32-byte nonce and bound trust",()=>{
  const s=active(v.assertion),r=retire(s),e=project(null,s,subject),f=project(s,r,service);
  valid(vs,s);valid(vs,r);valid(ve,e);valid(ve,f);
  assert.equal(Buffer.from(s.session_nonce,"base64url").length,32);assert.equal(hash(s),hash(s,jcsB));assert.equal(hash(r),hash(r,jcsB));
  assert.equal(reconstruct(e,null,s,subject,v.assertion),true);assert.equal(reconstruct(f,s,r,service,v.assertion),true);
  const substitutions=[
    {session_nonce:id("1")},{session_nonce:"A".repeat(43)},
    {trust_generation:2},{trust_manifest_sha256:"b".repeat(64)},
    {cluster_id:id("2")},{broker_key_id:"substitute"},
    {actor_principal_id:id("1")},{resulting_state_digest:"0".repeat(64)}
  ];
  for(const [event,before,after,actor] of [[e,null,s,subject],[f,s,r,service]]) {
    for(const patch of substitutions) {
      const [field,replacement]=Object.entries(patch)[0];
      assert.notEqual(event[field],replacement,"negative fixture must change "+field);
      assert.equal(reconstruct({...event,...patch},before,after,actor,v.assertion),false,"must reject "+field+" substitution for "+event.mutation_type);
    }
  }
  const changed={...r,trust_generation:2};assert.equal(reconstruct(project(s,changed,service),s,changed,service,v.assertion),false);
  assert.equal(reconstruct(project(r,r,service),r,r,service,v.assertion),false);
  assert.equal(reconstruct(project(null,{...s,session_nonce:v.assertion.server_challenge},subject),null,{...s,session_nonce:v.assertion.server_challenge},subject,v.assertion),false);
});
test("historical v2 schema remains valid; no silent nonce or token extension",()=>{
  for(const f of fixtures.event_fixtures.filter(f=>f.mutation_type.startsWith("session_registration."))){
    const old=compile(legacy,f.event_payload_schema_token);
    valid(old,f.positive_fixture);
    assert.equal(old({...f.positive_fixture,session_nonce:Buffer.alloc(32,77).toString("base64url")}),false);
    assert.equal(old({...f.positive_fixture,trust_generation:1}),false);
  }
  assert.equal(va(require("../schemas/gate-0.6.3.3/broker-v2-vector.json").assertion),false);
});
