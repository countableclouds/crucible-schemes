// Exercise browser selection without a DOM or any external dependencies.
'use strict';
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const html = fs.readFileSync(process.argv[2] || 'reports/assurance/dashboard.html', 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const context = {}; vm.createContext(context); vm.runInContext(script, context);
const v = context.AssuranceView, data = v.data;
const none = new Set(), all = new Set(data.rows.flatMap(r => r.premises.map(p => p.sha256)));
const baseline = v.best(data.rows, none, false, 'attack-bound', data.attackModel);
assert.equal(baseline.size, 211);
assert.equal(v.best(data.rows, all, false, 'correctness-bound', data.correctnessModel).size, 119);
assert.equal(v.best(data.rows, none, false, 'correctness-bound', data.correctnessModel).size, 53);
assert.equal(v.best(data.rows, all, true, 'correctness-bound', data.correctnessModel).size, 0);
assert.equal(v.best(data.rows, all, true, 'attack-bound', data.attackModel).size, 0);
assert.equal(v.fractionLess({numerator:'1',denominator:String(2n**1000n)}, {numerator:'1',denominator:String(2n**999n)}), true);
assert.equal(v.logInteger(String(2n**2000n)), 2000);
assert.match(v.failureLabel({numerator:'0',denominator:'1'}), /deterministic/);
assert.equal(data.rows.filter(r => r.kind==='native-attack-prediction' && v.eligible(r,all,false)).length, 0);
console.log('Assurance dashboard: exact selection, premise filtering, review gating and model separation passed.');
