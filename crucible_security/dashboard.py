"""Standalone preview of the future security card; no website deployment."""
import json


def render(projection):
    data = json.dumps(projection,separators=(",",":"),ensure_ascii=True,allow_nan=False).replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    return TEMPLATE.replace("__PROJECTION__",data)


TEMPLATE = r'''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Crucible · Known attack bounds</title>
<style>
:root{color-scheme:light;--ink:#182d2b;--muted:#526b67;--line:#d2dfd9;--accent:#116e60;--pending:#99631b}
*{box-sizing:border-box}body{margin:0;background:#f5f7f3;color:var(--ink);font:16px/1.55 system-ui,sans-serif}
main{max-width:1100px;margin:42px auto;padding:0 24px 60px}h1{font-size:36px;line-height:1.15;letter-spacing:-1px;margin:10px 0 16px}h2{font-size:21px;margin:0 0 16px}
p{max-width:820px}a{color:var(--accent)}.eyebrow{font-size:12px;letter-spacing:2px;text-transform:uppercase;color:var(--accent);font-weight:700}
.muted,small{color:var(--muted)}.panel{background:white;border:1px solid var(--line);border-radius:14px;padding:24px;margin-top:22px}
.stats{display:flex;gap:24px;flex-wrap:wrap;margin:24px 0}.stat b{display:block;font-size:28px}.stat span{font-size:13px;color:var(--muted)}
.controls{display:flex;gap:18px;flex-wrap:wrap;align-items:end}label{display:block;font-size:13px;color:var(--muted);flex:1;min-width:210px}select{display:block;width:100%;margin-top:6px;padding:10px;border:1px solid var(--line);border-radius:7px;color:var(--ink);background:white;font:inherit}
.badge{display:inline-block;background:#f7eedc;color:var(--pending);padding:4px 9px;border-radius:5px;font-size:12px;font-weight:600}
svg{width:100%;height:auto;display:block}#chart{margin-top:18px}.empty{padding:60px 16px;text-align:center;border:1px dashed var(--line);border-radius:8px}.table-scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{padding:12px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:500}td:first-child{font-weight:600}details{margin-top:15px}summary{cursor:pointer;color:var(--accent)}pre{white-space:pre-wrap;word-break:break-word;font-size:12px;max-height:360px;overflow:auto;background:#f4f6f2;padding:14px;border-radius:8px}.comparison{margin-top:18px;padding:16px;background:#edf5f1;border-radius:8px}button{font:inherit;background:var(--accent);color:white;border:0;border-radius:6px;padding:8px 12px;cursor:pointer}.note{border-left:3px solid var(--accent);padding-left:14px}
@media(max-width:600px){main{padding:0 14px 36px;margin-top:24px}h1{font-size:29px}.panel{padding:16px}.stats{gap:17px}label{min-width:100%}th,td{padding:10px 7px}}
</style><main>
<div class="eyebrow">Crucible / Security model preview</div>
<h1>Known attack bounds</h1>
<p>One experiment, one gate model, explicit proofs. The curves show the smallest supplied attack budgets at each exact configuration. New proofs can improve the envelope without changing the scheme.</p>
<div class="badge">Local design preview · Independent proof review pending</div>
<p id="accounting" class="muted"></p>
<div class="stats" id="stats"></div>
<section class="panel"><h2>Attack work across a construction</h2>
<div class="controls"><label>Construction<select id="construction"></select></label><label>Evidence shown<select id="evidence"><option value="supplied_bound">Supplied proofs, including pending review</option><option value="reviewed_bound">Independently reviewed proofs only</option></select></label></div>
<div id="chart"></div><p id="coverage" class="muted"></p><p id="path"></p><p id="remaining" class="muted"></p>
<details><summary>Inspect the winning proof and exact budget</summary><label>Configuration<select id="point"></select></label><p id="budget" class="muted"></p><pre id="proof"></pre><details><summary>Exact machine-readable record</summary><pre id="record"></pre></details></details>
</section>
<section class="panel"><h2>Compare two documented bounds</h2><p class="muted">Both entries use the same single-target IND-CCA experiment, at least 75% win probability, and the named computation model including preprocessing. This compares the attack bounds currently supplied.</p>
<div class="controls"><label>First configuration<select id="left"></select></label><label>Second configuration<select id="right"></select></label></div><div class="comparison" id="comparison"></div>
</section>
<section class="panel"><h2>Coverage across all constructions</h2><div class="table-scroll"><table><thead><tr><th>Construction</th><th>Configurations</th><th>Proof supplied</th><th>Reviewed</th></tr></thead><tbody id="inventory"></tbody></table></div></section>
<section class="panel"><h2>The comparison contract</h2><p class="note">A bound of 128 on this axis means an attack with a budget of at most 2¹²⁸ operations in the named gate model. The RAM profile counts elementary bit operations and bits read or written, with a memory-access price independent of memory size. Higher plotted bounds describe our current documented attacks; they do not certify that a scheme resists all cheaper attacks.</p>
<p>Unknown results remain gaps. Heuristic estimates and measured attack runs can later have their own evidence layers. Stage numbers are local to each construction; no security interpolation is made between configurations.</p>
<details><summary>Exact model and accounting rules</summary><pre id="model"></pre></details><p><a href="bounds.json">Download the exact records and proof hashes</a></p></section>
</main><script id="data" type="application/json">__PROJECTION__</script><script>
'use strict';
const data=JSON.parse(document.getElementById('data').textContent), $=id=>document.getElementById(id);
$('accounting').textContent=data.metric.label+' · '+data.metric.description+' Win probability: at least 75%.';
function magnitude(value){if(value===null)return 'not supplied';const bits=BigInt(value).toString(2);if(value==='0')return '0';if(bits.length<=20)return BigInt(value).toString();const keep=Math.min(53,bits.length),log=Math.log2(parseInt(bits.slice(0,keep),2))+bits.length-keep;return '2^'+log.toFixed(3)}
function node(tag,text){const x=document.createElement(tag);if(text!==undefined)x.textContent=text;return x}
function option(select,value,text){const x=node('option',text);x.value=value;select.append(x)}
for(const [key,label] of [['constructions','constructions'],['configurations','configurations'],['supplied_coverage','with a supplied proof'],['reviewed_coverage','independently reviewed']]){const x=node('div');x.className='stat';x.append(node('b',data.summary[key]),node('span',label));$('stats').append(x)}
data.series.forEach((s,i)=>{option($('construction'),i,s.scheme+' @ '+s.release);const tr=node('tr');[s.scheme+' @ '+s.release,s.configurations.length,s.configurations.filter(c=>c.supplied_bound).length,s.configurations.filter(c=>c.reviewed_bound).length].forEach(v=>tr.append(node('td',v)));$('inventory').append(tr)});
const byID=new Map(data.records.map(r=>[r.record.id,r]));
const eligible=[];data.series.forEach(s=>s.configurations.forEach(c=>{if(c.supplied_bound)eligible.push({s,c})}));
for(const id of ['left','right'])eligible.forEach((x,i)=>option($(id),i,x.c.label));
if(eligible.length>1)$('right').value=String(eligible.findIndex(x=>x.s.scheme==='rsa-kem')>=0?eligible.findIndex(x=>x.s.scheme==='rsa-kem'):eligible.length-1);
function compare(){const a=eligible[Number($('left').value)],b=eligible[Number($('right').value)];$('comparison').replaceChildren();if(!a||!b){$('comparison').textContent='Two compatible supplied bounds are needed.';return}for(const x of [a,b]){const bound=x.c.supplied_bound;$('comparison').append(node('div',x.c.label+': '+bound.log2_gates_upper_bound.toFixed(3)+' '+data.metric.axis_label+' · '+bound.review),node('p',byID.get(bound.record_id).record.label))}$('comparison').append(node('small','Same experiment and unit. These are finite upper bounds, not measured runtimes or security lower bounds.'))}
function inspect(){const s=data.series[Number($('construction').value)],c=s.configurations[Number($('point').value)],b=c&&c[$('evidence').value],entry=b&&byID.get(b.record_id);$('record').textContent=entry?JSON.stringify(entry,null,2):'No qualifying bound for this configuration in the selected evidence layer.';if(!entry){$('proof').textContent='No proof selected.';$('budget').textContent='';return}const r=entry.record,z=entry.computed,source=r.derivation&&r.derivation.source_record;$('proof').textContent=(source?'ATTACK ARGUMENT\n\n'+data.proof_documents[source.proof.sha256].text+'\n\nMODEL CONVERSION\n\n':'')+data.proof_documents[r.proof.sha256].text;$('budget').textContent='Total budget: '+z.log2_gates_upper_bound.toFixed(3)+' '+data.metric.axis_label+'. Elementary bit operations: '+magnitude(z.elementary_bit_operations_upper_bound)+'. Bits read: '+magnitude(z.memory_read_bits_upper_bound)+'. Bits written: '+magnitude(z.memory_write_bits_upper_bound)+'. Live-storage upper bound: '+magnitude(z.live_bits_upper_bound)+' bits.'}
function svgNode(tag,attrs,text){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const[k,v]of Object.entries(attrs))n.setAttribute(k,v);if(text!==undefined)n.textContent=text;return n}
function draw(){const s=data.series[Number($('construction').value)],field=$('evidence').value,points=s.configurations.filter(c=>c[field]&&c.stage!==null);$('chart').replaceChildren();$('point').replaceChildren();s.configurations.forEach((c,i)=>option($('point'),i,c.label));$('coverage').textContent=points.length+' of '+s.configurations.length+' configurations shown. Y axis: '+data.metric.axis_label+'. X axis: this construction’s registered stage.';$('path').textContent=s.assessment.path;$('remaining').textContent=s.assessment.remaining;if(!points.length){const hasUnstaged=s.configurations.some(c=>c[field]);const empty=node('div',hasUnstaged?'Bounds exist for configurations outside the stage route; inspect them below.':field==='reviewed_bound'?'No independently reviewed bound recorded.':'No applicable attack bound supplied yet.');empty.className='empty';$('chart').append(empty);inspect();return}
const canvasWidth=Math.max(280,Math.min(960,$('chart').clientWidth));const svg=svgNode('svg',{viewBox:'0 0 '+canvasWidth+' 350',role:'img','aria-label':'Known attack upper bounds by registered stage'});svg.append(svgNode('title',{},s.scheme+' attack work'));const width=canvasWidth-95,height=255,x0=65,y0=20,n=Math.max(1,...s.configurations.map(c=>c.stage||0)),ys=points.map(c=>c[field].log2_gates_upper_bound);let lo=Math.floor(Math.min(...ys)/10)*10,hi=Math.ceil(Math.max(...ys)/10)*10;if(hi===lo)hi=lo+10;const X=i=>x0+(n===1?width/2:(i-1)/(n-1)*width),Y=y=>y0+height-(y-lo)/(hi-lo)*height;
for(let i=0;i<=5;i++){const value=lo+(hi-lo)*i/5,y=Y(value);svg.append(svgNode('line',{x1:x0,y1:y,x2:x0+width,y2:y,stroke:'#dce5df'}),svgNode('text',{x:x0-12,y:y+5,'text-anchor':'end',fill:'#526b67','font-size':'13'},value.toFixed(0)))}
for(const c of points){const b=c[field],circle=svgNode('circle',{cx:X(c.stage),cy:Y(b.log2_gates_upper_bound),r:4,fill:b.review==='accepted'?'#116e60':'#ae762a'});circle.append(svgNode('title',{},c.label+': '+b.log2_gates_upper_bound.toFixed(3)+' '+data.metric.axis_label+'; '+b.review));svg.append(circle)}
for(const i of [...new Set([1,Math.ceil(n/2),n])])svg.append(svgNode('text',{x:X(i),y:302,'text-anchor':'middle',fill:'#526b67','font-size':'13'},String(i)));
svg.append(svgNode('text',{x:canvasWidth/2,y:336,'text-anchor':'middle',fill:'#526b67','font-size':'14'},'Registered stage'),svgNode('text',{x:16,y:14,fill:'#526b67','font-size':'13'},data.metric.axis_label));$('chart').append(svg);inspect()}
$('construction').addEventListener('change',draw);$('evidence').addEventListener('change',draw);$('point').addEventListener('change',inspect);$('left').addEventListener('change',compare);$('right').addEventListener('change',compare);window.addEventListener('resize',draw);$('model').textContent=JSON.stringify(data.model,null,2);draw();compare();
</script></html>'''
