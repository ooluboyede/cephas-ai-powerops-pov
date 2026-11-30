"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const adminUrl=process.env.POWEROPS_PG_ADMIN_URL;
test("disposable stock PostgreSQL authority storage constraints and privilege denial",{skip:!adminUrl},async()=>{
 const {Client}=require("pg"),url=new URL(adminUrl);
 assert.ok(["localhost","127.0.0.1","[::1]"].includes(url.hostname)&&url.pathname==="/powerops_test","only the local disposable CI test database is allowed");
 const admin=new Client({connectionString:adminUrl});await admin.connect();
 const dbname="powerops_authority_"+crypto.randomBytes(6).toString("hex"),role="powerops_authority_probe_"+crypto.randomBytes(6).toString("hex"),owner="powerops_authority_fixture_owner",ns="powerops_authority_fixture";
 let db,probe,createdDB=false,createdRole=false,installed=false;
 try{
  const r=await admin.query("SELECT to_regrole($1) AS owner",[owner]);assert.equal(r.rows[0].owner,null,"fixture owner already exists");
  await admin.query("CREATE DATABASE "+dbname+" TEMPLATE template0");createdDB=true;
  const target=new URL(adminUrl);target.pathname="/"+dbname;db=new Client({connectionString:target.toString()});await db.connect();
  await db.query(fs.readFileSync(path.join(__dirname,"../docs/prototypes/gate-0.6.3.3/authority-storage-candidate-v2.sql"),"utf8"));installed=true;
  const password=crypto.randomBytes(24).toString("hex");
  await db.query("CREATE ROLE "+role+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'");createdRole=true;
  const id=n=>n.repeat(8)+"-"+n.repeat(4)+"-4"+n.repeat(3)+"-8"+n.repeat(3)+"-"+n.repeat(12);
  const values=[id("1"),id("2"),16384,16385,12345,"2026-11-30T17:00:00Z",Buffer.alloc(32,77),id("3"),id("4"),1,1,1,1,1,"a".repeat(64),id("5"),id("6"),"test-key",id("7"),"https://idp.example.invalid","test-token-00000001","2026-11-30T17:00:05Z","active",null,"not_retired"];
  const cols="session_registration_id,cluster_id,database_oid,role_oid,backend_pid,backend_start,session_nonce,login_binding_id,mapping_id,mapping_version,captured_login_epoch,authn_generation,credential_generation,trust_generation,trust_manifest_sha256,tenant_id,business_unit_id,broker_key_id,assertion_jti,idp_issuer,idp_jti,registered_at,registration_state,retired_at,retirement_reason";
  const insert="INSERT INTO "+ns+".session_registration("+cols+") VALUES("+values.map((_,i)=>"$"+(i+1)).join(",")+")";
  await db.query(insert,values);
  const fail=(sql,params,code)=>assert.rejects(db.query(sql,params),e=>e.code===code);
  const duplicate=[...values];duplicate[0]=id("8");duplicate[6]=Buffer.alloc(32,78);await fail(insert,duplicate,"23505");
  const short=[...duplicate];short[4]=12346;short[6]=Buffer.alloc(16);await fail(insert,short,"23514");
  const bad=[...duplicate];bad[4]=12346;bad[14]="invalid";await fail(insert,bad,"23514");
  const ar="INSERT INTO "+ns+".assertion_replay VALUES($1,$2,$3)",av=[id("7"),"2026-11-30T17:00:20Z","2026-11-30T17:00:50Z"];
  await db.query(ar,av);await fail(ar,av,"23505");await fail(ar,[id("8"),av[1],"2026-11-30T17:00:49Z"],"23514");
  const ir="INSERT INTO "+ns+".idp_replay VALUES($1,$2,$3,$4)",iv=["https://idp.example.invalid","test-token-00000001","2026-11-30T17:01:00Z","2026-11-30T17:01:30Z"];
  await db.query(ir,iv);await fail(ir,iv,"23505");await fail(ir,[iv[0],"short",iv[2],iv[3]],"23514");
  await db.query("BEGIN");try{await db.query(ar,[id("8"),av[1],av[2]]);await fail(ir,iv,"23505");}finally{await db.query("ROLLBACK");}
  assert.equal((await db.query("SELECT count(*)::int AS n FROM "+ns+".assertion_replay")).rows[0].n,1);
  assert.deepEqual((await db.query("SELECT octet_length(session_nonce) AS n,trust_manifest_sha256 AS digest FROM "+ns+".session_registration")).rows,[{n:32,digest:"a".repeat(64)}]);
  target.username=role;target.password=password;probe=new Client({connectionString:target.toString()});await probe.connect();
  for(const table of ["session_registration","assertion_replay","idp_replay"]){for(const sql of ["SELECT * FROM ","DELETE FROM ","TRUNCATE "])await assert.rejects(probe.query(sql+ns+"."+table),e=>e.code==="42501");}
  await assert.rejects(probe.query("SET ROLE "+owner),e=>e.code==="42501");
 }finally{
  try{if(probe)await probe.end();if(db)await db.end();if(createdDB)await admin.query("DROP DATABASE "+dbname+" WITH (FORCE)");if(createdRole)await admin.query("DROP ROLE "+role);if(installed)await admin.query("DROP ROLE "+owner);}finally{await admin.end();}
 }
});

test("authority storage fixture v2 changes only the three intended columns",()=>{
 const root=path.join(__dirname,"../docs/prototypes/gate-0.6.3.3");
 const original=fs.readFileSync(path.join(root,"authority-storage-candidate.sql"),"utf8");
 const revised=fs.readFileSync(path.join(root,"authority-storage-candidate-v2.sql"),"utf8");
 const lines=revised.split("\n");
 const inserted=lines.filter(l=>/^    (trust_manifest_sha256|tenant_id|business_unit_id) /.test(l));
 assert.deepEqual(inserted,["    trust_manifest_sha256 text COLLATE \"C\" NOT NULL CHECK (octet_length(trust_manifest_sha256) = 64 AND trust_manifest_sha256 !~ '[^a-f0-9]'),","    tenant_id uuid NOT NULL,","    business_unit_id uuid NOT NULL,"]);
 assert.equal(lines.filter(l=>!/^    (trust_manifest_sha256|tenant_id|business_unit_id) /.test(l)).join("\n"),original);
 assert.equal((revised.match(/^CREATE TABLE /gm)||[]).length,3);
 assert.equal((revised.match(/^COMMIT;$/gm)||[]).length,1);
});
