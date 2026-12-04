"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Ajv2020 = require("ajv/dist/2020");
const addFormats = require("ajv-formats");
const jcsA = require("canonicalize");
const jcsB = require("json-canonicalize").canonicalize;
const schema = require("../schemas/gate-0.6.3.3/broker-v2.schema.json");
const v = require("../schemas/gate-0.6.3.3/broker-v2-vector.json");
const ajv = new Ajv2020({allErrors:true, strict:false, validateFormats:true});
addFormats(ajv);
const check = Object.fromEntries(["challenge","assertion"].map(k => [k, ajv.compile({$schema:schema.$schema,$defs:schema.$defs,$ref:"#/$defs/"+k})]));
const key = crypto.createPublicKey({key:Buffer.concat([Buffer.from("302a300506032b6570032100","hex"),Buffer.from(v.public_key_hex,"hex")]),format:"der",type:"spki"});
function preimage(a, canonicalizer) {
  const {signature_base64url, ...unsigned} = a;
  return Buffer.concat([Buffer.from("CEPHAS-POWEROPS-SESSION-REGISTRATION-V2\0","ascii"),Buffer.from(canonicalizer(unsigned),"utf8")]);
}
function verifies(a) {
  return crypto.verify(null,preimage(a,jcsA),key,Buffer.from(a.signature_base64url,"base64url"));
}
test("candidate challenge and assertion schemas close all fields", () => {
  for (const k of ["challenge","assertion"]) {
    assert.equal(check[k](v[k]),true,JSON.stringify(check[k].errors));
    for (const field of Object.keys(v[k])) {
      const copy = {...v[k]}; delete copy[field];
      assert.equal(check[k](copy),false,"missing "+field);
    }
    assert.equal(check[k]({...v[k],unexpected:true}),false);
  }
  for (const a of [{database_oid:0},{role_oid:4294967296},{login_epoch:1.5},{mapping_version:9007199254740992},{tls_exporter_base64url:"A".repeat(42)+"B"},{signature_base64url:"A".repeat(85)+"B"},{expires_at:"2026-11-30T17:00:20Z"},{idp_subject:"a b"}]) {
    assert.equal(check.assertion({...v.assertion,...a}),false,JSON.stringify(a));
  }
});
test("two JCS implementations and Ed25519 match fixed synthetic vector", () => {
  const a=preimage(v.assertion,jcsA), b=preimage(v.assertion,jcsB);
  assert.deepEqual(a,b);
  assert.equal(a.length,v.preimage_length);
  assert.equal(crypto.createHash("sha256").update(a).digest("hex"),v.preimage_sha256);
  assert.equal(verifies(v.assertion),true);
});
test("signed fields cannot be substituted", () => {
  for(const change of [{database_oid:16386},{role_oid:16386},{backend_pid:12346},{login_epoch:2},{tls_exporter_base64url:"A".repeat(43)},{server_challenge:"A".repeat(43)},{idp_jti:"test-token-2"},{broker_key_id:"other-key"},{assertion_schema:"cephas.powerops.session-registration.v1"}]){
    assert.equal(verifies({...v.assertion,...change}),false,JSON.stringify(change));
  }
  const sig=Buffer.from(v.assertion.signature_base64url,"base64url");sig[0]^=1;
  assert.equal(verifies({...v.assertion,signature_base64url:sig.toString("base64url")}),false);
});
