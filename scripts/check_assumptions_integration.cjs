#!/usr/bin/env node
'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const directory=process.argv[2]||'reports/assumptions-integration';
const context={};context.window=context;vm.createContext(context);
for(const file of ['data.js','model.js'])vm.runInContext(fs.readFileSync(path.join(directory,file),'utf8'),context);
const data=context.CRUCIBLE_PREVIEW_DATA,M=context.CrucibleEvidencePreview,records=data.records;
assert.equal(data.schemes.reduce((n,s)=>n+s.stages.length,0),122);
const none=new Set(),all=new Set(Object.values(records).filter(r=>r.kind==='hypothesis').map(r=>r.ref.sha256));
assert.equal(Object.values(records).filter(r=>M.available(r,none)).length,55);
assert.equal(Object.values(records).filter(r=>M.available(r,all)).length,121);
const ml=data.schemes.find(s=>s.id==='mlkem'),hqc=data.schemes.find(s=>s.id==='hqc'),rsa=data.schemes.find(s=>s.id==='rsa');
assert.equal(M.point(ml.stages[0],'public','encapsulate',records,none),56);
assert.equal(M.point(ml.stages[0],'cipher','encapsulate',records,none),24);
assert.equal(M.point(ml.stages[0],'time','encapsulate',records,none),4.292);
assert.equal(M.point(ml.stages[0],'ram','encapsulate',records,none),407944);
assert.equal(M.point(ml.stages[5],'attack','encapsulate',records,all),null);
assert.equal(records[ml.stages[0].attack].computed.total_gates_upper_bound,'99777088');
assert.ok(Math.abs(M.correctnessExponent(records[hqc.stages[0].correctness]) - 407) < 1e-9);
assert.equal(M.point(hqc.stages[0],'correctness','encapsulate',records,none),null);
assert.equal(hqc.stages.filter(s=>M.available(records[s.correctness],all)).length,66);
const missing=new Set(all);missing.delete(records['hqc-finite-xof-transfer-v1'].ref.sha256);
assert.equal(hqc.stages.filter(s=>M.available(records[s.correctness],missing)).length,0);
assert.equal(ml.stages.filter(s=>M.available(records[s.attack],missing)).length,5);
assert.equal(records['hqc-finite-xof-transfer-v1'].used_by.length,66);
assert.equal(records['hqc-correlated-noise-domination-v1'].used_by.length,66);
assert.equal(records['rsa-v4-permutation'].used_by.length,150);
assert.equal(rsa.stages.filter(s=>M.available(records[s.correctness],none)).length,50);
for(const s of rsa.stages){assert.equal(M.correctnessExponent(records[s.correctness]),null);assert.equal(M.available(records[s.security],all),false);}
for(const r of Object.values(records)){
  for(const route of r.routes){
    assert.ok(route.ref.id&&/^[a-f0-9]{64}$/.test(route.ref.sha256));
    for(const p of route.premises){assert.ok(records[p.statement.id]);assert.equal(records[p.statement.id].ref.sha256,p.statement.sha256);}
  }
}
// Display choices do not mutate research records or reviews.
const before=JSON.stringify(records);M.available(records[hqc.stages[0].correctness],all);assert.equal(JSON.stringify(records),before);
const app=fs.readFileSync(path.join(directory,'app.js'),'utf8');new vm.Script(app);
assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|\.innerHTML\s*=/.test(app));
assert.ok(app.includes("event.preventDefault();const note="));
console.log('Website preview: exact resource fixtures, 55/121 premise policies, 66-result impact, zero bounds, incomplete security, exact references and no network writes checked');
