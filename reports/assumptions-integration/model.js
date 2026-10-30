/* Pure display selection; predicates mirror the exported draft's premise policy. */
(function (root) {
  'use strict';
  function available(record, selected) {
    return Boolean(record && record.computed.numeric && record.routes.some(route =>
      !route.unfilled.length && !route.blocked.length && route.assumed.every(p => selected.has(p.sha256))));
  }
  function logInteger(decimal) {
    const s = String(decimal).replace(/^0+/, '');
    if (!s) return -Infinity;
    return Math.log2(Number(s.slice(0, 15))) + Math.max(0, s.length - 15) * Math.log2(10);
  }
  function correctnessExponent(record) {
    const p = record?.value.failure_upper_bound;
    if (!p || p.numerator === '0') return null;
    return logInteger(p.denominator) - logInteger(p.numerator);
  }
  function point(stage, metric, operation, records, selected) {
    if (metric === 'public') return stage.sizes.public_key;
    if (metric === 'cipher') return stage.sizes.ciphertext;
    if (metric === 'time') return stage.times[operation].median_us;
    if (metric === 'ram') return stage.ram[operation];
    const record = records[stage[metric === 'attack' ? 'attack' : 'correctness']];
    if (!available(record, selected)) return null;
    return metric === 'attack' ? record.computed.log2_gates_upper_bound : correctnessExponent(record);
  }
  root.CrucibleEvidencePreview = {available, logInteger, correctnessExponent, point};
})(typeof window === 'object' ? window : globalThis);
