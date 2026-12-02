'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

// Synthetic discovery reference only. Trusted mapping and normalized event input
// are preconditions, not an implemented AMI authentication or vendor adapter.
function assess({tenant, transformer, now, events, mapping}) {
  if (!tenant || !transformer || !Number.isSafeInteger(now)) throw Error('invalid scope');
  const allowed = new Set(['power_loss', 'power_restore', 'heartbeat', 'communications_loss']);
  const seen = new Map(), latest = new Map();
  for (const e of events) {
    const m = Object.hasOwn(mapping, e.meter) && mapping[e.meter];
    if (!m || m.tenant !== tenant || e.tenant !== tenant || m.transformer !== transformer || !['transformer', 'customer'].includes(m.kind)) throw Error('untrusted scope');
    if (typeof e.id !== 'string' || !e.id || !allowed.has(e.type) || !Number.isSafeInteger(e.at) || e.at > now) throw Error('invalid event');
    const key = JSON.stringify([e.meter,e.id]);
    const value = JSON.stringify([e.type,e.at]);
    if (seen.has(key) && seen.get(key) !== value) throw Error('conflicting duplicate');
    seen.set(key,value);
    if (now-e.at > 300000 || !['power_loss','power_restore'].includes(e.type)) continue;
    const old = latest.get(e.meter);
    if (old && old.at === e.at && old.type !== e.type) throw Error('ambiguous event ordering');
    if (!old || e.at > old.at) latest.set(e.meter,e);
  }
  const loss = [...latest.values()].filter(e=>e.type==='power_loss');
  const restored = [...latest.values()].filter(e=>e.type==='power_restore');
  const direct = loss.some(e=>mapping[e.meter].kind==='transformer');
  const customers = loss.filter(e=>mapping[e.meter].kind==='customer');
  const correlated = customers.some(a=>customers.some(b=>a.meter!==b.meter && Math.abs(a.at-b.at)<=60000));
  // Neither silence nor an old alarm establishes outage or restoration.
  // Fresh restoration evidence requires operator investigation of mixed signals.
  const state = loss.length && restored.length ? 'mixed_evidence_review' : direct || correlated ? 'suspected_supply_loss_review' : loss.length ? 'isolated_loss_review' : 'insufficient_outage_evidence';
  return {state, evidence:loss.map(e=>e.meter).sort(), advisoryOnly:true};
}
const now=1000000, tenant='QA', transformer='TX1';
const mapping={a:{tenant,transformer,kind:'customer'},b:{tenant,transformer,kind:'customer'},t:{tenant,transformer,kind:'transformer'},foreign:{tenant:'OTHER',transformer,kind:'customer'},other:{tenant,transformer:'TX2',kind:'customer'}};
const event=(meter,type='power_loss',at=now-1000,id='1')=>({meter,type,at,id,tenant});
const run=(...events)=>assess({tenant,transformer,now,events,mapping});
test('missing data is not a confirmed outage',()=>assert.equal(run().state,'insufficient_outage_evidence'));
test('communications failure is not supply failure',()=>assert.equal(run(event('a','communications_loss'),event('b','communications_loss')).state,'insufficient_outage_evidence'));
test('one customer is isolated evidence',()=>assert.equal(run(event('a')).state,'isolated_loss_review'));
test('two distinct meters correlate within window',()=>assert.deepEqual(run(event('a'),event('b')),{state:'suspected_supply_loss_review',evidence:['a','b'],advisoryOnly:true}));
test('direct transformer loss is advisory',()=>assert.equal(run(event('t')).state,'suspected_supply_loss_review'));
test('duplicates do not inflate corroboration',()=>assert.equal(run(event('a'),event('a')).state,'isolated_loss_review'));
test('conflicting duplicate fails closed',()=>assert.throws(()=>run(event('a'),event('a','power_restore')),/conflicting duplicate/));
test('out of order restoration supersedes loss',()=>assert.equal(run(event('a','power_restore',now-500,'2'),event('a')).state,'insufficient_outage_evidence'));
test('mixed evidence requires review',()=>assert.equal(run(event('t'),event('a','power_restore')).state,'mixed_evidence_review'));
test('old alarms and separated loss events do not corroborate',()=>{assert.equal(run(event('a','power_loss',now-300001)).state,'insufficient_outage_evidence');assert.equal(run(event('a'),event('b','power_loss',now-61001)).state,'isolated_loss_review');});
test('cross tenant and transformer mapping denied',()=>{assert.throws(()=>run(event('foreign')),/untrusted scope/);assert.throws(()=>run(event('other')),/untrusted scope/);});
test('unknown meter, future timestamp, unknown event denied',()=>{assert.throws(()=>run(event('unknown')),/untrusted scope/);assert.throws(()=>run(event('a','power_loss',now+1)),/invalid event/);assert.throws(()=>run(event('a','trip')),/invalid event/);});
test('equal time conflicting states denied',()=>assert.throws(()=>run(event('a'),event('a','power_restore',now-1000,'2')),/ambiguous event ordering/));
