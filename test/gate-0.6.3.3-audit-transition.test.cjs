"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto");
const Ajv=require("ajv/dist/2020"),formats=require("ajv-formats"),jcs=require("canonicalize"),jcs2=require("json-canonicalize").canonicalize;
const legacy=require("../schemas/gate-0.6.3.2/audit-registry-v2.schema.json"),fixtures=require("../schemas/gate-0.6.3.2/fixture-catalog.v1.json");
const candidate=require("../schemas/gate-0.6.3.3/audit-transition-candidate-v3.schema.json");
const v=require("../schemas/gate-0.6.3.3/broker-v3-vector.json");
const ajv=new Ajv({allErrors:true,strict:false,validateFormats:true});formats(ajv);
const validators=new Map();
function check(s,k){const id=s.title+"/"+k;if(!validators.has(id))validators.set(id,ajv.compile({$schema:s.$schema,$defs:s.$defs,$ref:"#/$defs/"+k}));return validators.get(id);}
const routes=candidate["x-routes"],route=m=>routes.find(r=>r.mutation_type===m);
const hash=(o,canon=jcs)=>crypto.createHash("sha256").update(canon(o),"utf8").digest("hex");
const clone=o=>JSON.parse(JSON.stringify(o));
const id=n=>n.repeat(8)+"-"+n.repeat(4)+"-4"+n.repeat(3)+"-8"+n.repeat(3)+"-"+n.repeat(12);
const valid=(f,o)=>assert.equal(f(o),true,JSON.stringify(f.errors));
function payload(e,historical=false){
 const r=route(e.mutation_type);if(!r||r.event_type!==e.event_type)return false;
 const tuple=historical&&e.registry_version===2?["cephas.powerops.audit-payload-registry.v2",2,"cephas.powerops.audit-event-envelope.v2","cephas.powerops.mutation.v1","cephas.powerops.mutation-manifest.v1",r.historical_payload_token]:[r.write_registry_token,r.write_registry_version,r.write_envelope_token,r.write_mutation_token,r.write_manifest_token,r.write_payload_token];
 if(["registry_token","registry_version","event_envelope_schema_token","mutation_schema_version","manifest_schema_token","event_payload_schema_token"].some((k,i)=>e[k]!==tuple[i]))return false;
 return check(tuple[1]===2?legacy:candidate,tuple[5])(e);
}
const fields=["database_oid","role_oid","backend_pid","backend_start","login_binding_id","mapping_id","mapping_version","login_epoch","credential_generation","authn_generation","trust_generation","trust_manifest_sha256","broker_key_id","assertion_jti","idp_issuer","idp_jti"];
const active={schema_token:"cephas.powerops.session-state.v1",session_registration_id:id("8"),cluster_id:v.assertion.audience_cluster_id,...Object.fromEntries(fields.map(k=>[k,v.assertion[k]])),session_nonce:Buffer.alloc(32,77).toString("base64url"),registered_at:"2026-11-30T17:00:05.000000Z",tenant_id:id("9"),business_unit_id:id("a"),registration_state:"active",retired_at:null,retirement_reason:"not_retired"};
const retired={...active,registration_state:"retired",retired_at:"2026-11-30T17:01:05.000000Z",retirement_reason:"disconnect"};
const subject={actor_kind:"authenticated_principal",actor_principal_id:id("5"),actor_login_binding_id:active.login_binding_id,actor_mapping_version:active.mapping_version};
const service={actor_kind:"provisioned_lifecycle_service",actor_principal_id:id("6"),actor_login_binding_id:id("7"),actor_mapping_version:1};
const eventFields=["session_registration_id","cluster_id","session_nonce",...fields,"tenant_id","business_unit_id"];
function make(created){
 const before=created?null:active,after=created?active:retired,actor=created?subject:service;
 const r=route("session_registration."+(created?"created":"retired")),e=clone(fixtures.event_fixtures.find(f=>f.mutation_type===r.mutation_type).positive_fixture);
 Object.assign(e,{registry_token:r.write_registry_token,registry_version:3,event_envelope_schema_token:r.write_envelope_token,mutation_schema_version:r.write_mutation_token,manifest_schema_token:r.write_manifest_token,event_payload_schema_token:r.write_payload_token,mutation_id:id(created?"b":"c"),operation_id:id("d"),...actor,initiating_mutation_id:null,...Object.fromEntries(eventFields.map(k=>[k,after[k]])),scope_kind:"tenant_business_unit",prior_status:created?null:"active",resulting_status:after.registration_state,prior_state_digest:created?null:hash(before),resulting_state_digest:hash(after),reason_code:created?"REGISTERED":"DISCONNECT",mutation_event_count:1,mutation_event_index:0});
 if(!created)e.retirement_reason_code=e.reason_code;
 e.affected_mapping_ids=[after.mapping_id];e.affected_scope_keys=[{scope_kind:e.scope_kind,tenant_id:e.tenant_id,business_unit_id:e.business_unit_id}];
 e.affected_object_refs=[{object_type:"session_registration",object_id:after.session_registration_id,version_id:created?"1":"2"}];
 const m={schema_token:r.write_manifest_token,schema_version:2,mutation_id:e.mutation_id,operation_id:e.operation_id,mutation_type:e.mutation_type,...actor,initiating_mutation_id:null,reason_code:e.reason_code,created_at:created?after.registered_at:after.retired_at,affected_mapping_ids:e.affected_mapping_ids,affected_scope_keys:e.affected_scope_keys,affected_object_refs:e.affected_object_refs,changed_objects:[{object_type:"session_registration",object_id:after.session_registration_id,prior_version:created?null:"1",resulting_version:created?"1":"2",prior_state_sha256:e.prior_state_digest,resulting_state_sha256:e.resulting_state_digest}],expected_events:[{scope_kind:e.scope_kind,tenant_id:e.tenant_id,business_unit_id:e.business_unit_id,event_type:e.event_type,event_payload_schema_token:e.event_payload_schema_token,mutation_event_index:0}],expected_event_count:1};
 e.mutation_payload_sha256=hash(m);return {m,e,before,after,actor};
}
function reconstruct(m,events,before,after,actor){
 if(!check(candidate,"mutationManifest")(m)||events.length!==1||!check(candidate,"sessionState")(after)||(before!==null&&!check(candidate,"sessionState")(before)))return false;
 const e=events[0],x=m.expected_events[0],s=m.affected_scope_keys[0],created=before===null;
 if(!payload(e)||e.mutation_payload_sha256!==hash(m)||e.manifest_schema_token!==m.schema_token||e.mutation_type!=="session_registration."+(created?"created":"retired"))return false;
 for(const k of ["mutation_id","operation_id","mutation_type","actor_kind","initiating_mutation_id","actor_principal_id","actor_login_binding_id","actor_mapping_version","reason_code","affected_mapping_ids","affected_scope_keys","affected_object_refs"])if(jcs(e[k])!==jcs(m[k]))return false;
 for(const k of Object.keys(actor))if(e[k]!==actor[k])return false;
 for(const k of eventFields)if(e[k]!==after[k])return false;
 for(const k of ["scope_kind","tenant_id","business_unit_id"])if(e[k]!==x[k]||e[k]!==s[k])return false;
 for(const k of ["event_type","event_payload_schema_token","mutation_event_index"])if(e[k]!==x[k])return false;
 if(e.mutation_event_count!==m.expected_event_count||!m.affected_mapping_ids.includes(after.mapping_id)||e.resulting_state_digest!==hash(after)||e.prior_state_digest!==(created?null:hash(before)))return false;
 const objects=m.changed_objects.filter(o=>o.object_type==="session_registration"&&o.object_id===after.session_registration_id);
 if(objects.length!==1)return false;
 const o=objects[0];if(o.prior_state_sha256!==e.prior_state_digest||o.resulting_state_sha256!==e.resulting_state_digest)return false;
 if(created)return after.registration_state==="active"&&actor.actor_login_binding_id===after.login_binding_id&&actor.actor_mapping_version===after.mapping_version&&o.prior_version===null&&o.resulting_version==="1"&&e.initiating_mutation_id===null;
 if(before.registration_state!=="active"||after.registration_state!=="retired"||after.retired_at<before.registered_at)return false;
 if(Object.keys(before).some(k=>!["registration_state","retired_at","retirement_reason"].includes(k)&&before[k]!==after[k]))return false;
 return o.prior_version==="1"&&o.resulting_version==="2"&&e.reason_code===after.retirement_reason.toUpperCase()&&e.retirement_reason_code===e.reason_code&&(!["REVOKED","CREDENTIAL_ROTATED","TRUST_ROTATED","RECONCILED"].includes(e.reason_code)||e.initiating_mutation_id!==null);
}
test("all 62 historical routes retained and exact version tuples dispatched",()=>{
 assert.equal(routes.length,62);assert.equal(new Set(routes.map(r=>r.mutation_type)).size,62);
 for(const f of fixtures.event_fixtures){const r=route(f.mutation_type);assert.equal(r.historical_payload_token,f.event_payload_schema_token);assert.equal(payload(f.positive_fixture,true),true,f.mutation_type);assert.equal(payload(f.positive_fixture),!f.mutation_type.startsWith("session_registration."),f.mutation_type);}
});
test("session V3 state, manifest, actor, scope and exact event reconstruction",()=>{
 for(const created of [true,false]){
  const {m,e,before,after,actor}=make(created),verify=(manifest,events)=>reconstruct(manifest,events,before,after,actor);
  valid(check(candidate,"sessionState"),after);valid(check(candidate,"mutationManifest"),m);assert.equal(hash(m),hash(m,jcs2));assert.equal(hash(after),hash(after,jcs2));assert.equal(verify(m,[e]),true);
  assert.equal(verify(m,[]),false);assert.equal(verify(m,[e,e]),false);
  const patches=[{registry_version:2},{manifest_schema_token:"cephas.powerops.mutation-manifest.v1"},{event_payload_schema_token:route(e.mutation_type).historical_payload_token},{tenant_id:id("1")},{actor_kind:created?"provisioned_lifecycle_service":"authenticated_principal"},{resulting_state_digest:"0".repeat(64)},{mutation_payload_sha256:"0".repeat(64)},{mutation_event_index:1},{trust_generation:2}];
  for(const patch of patches){const [k,value]=Object.entries(patch)[0];assert.notEqual(e[k],value,k);assert.equal(verify(m,[{...e,...patch}]),false,k);}
  const wrong=clone(m);wrong.expected_events[0].scope_kind="global";assert.equal(check(candidate,"mutationManifest")(wrong),false);
  const wrongActor={...m,actor_principal_id:id("1")};assert.equal(verify(wrongActor,[{...e,mutation_payload_sha256:hash(wrongActor)}]),false);
 }
});
