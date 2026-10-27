/* Source-level dashboard checks; this does not claim browser or visual review. */
'use strict';
function checkDashboard(source) {
  class Element {
    constructor(tag='div'){this.tag=tag;this.children=[];this.style={};this.attrs={};this.dataset={};this.events={};this.textContent='';this.checked=false;this.classList={toggle(){},remove(){}};}
    append(...items){this.children.push(...items)}
    replaceChildren(...items){this.children=[...items];this._value=undefined}
    setAttribute(k,v){this.attrs[k]=v}
    addEventListener(k,v){this.events[k]=v}
    get value(){return this._value??(this.tag==='select'?this.children[0]?.value??'':'')}
    set value(v){this._value=String(v)}
    get selectedOptions(){return this.children.filter(x=>x.value===this.value)}
    get lastChild(){return this.children.at(-1)}
    get id(){return this._id}
    set id(value){this._id=value;elements.set(value,this)}
  }
  const assert=(condition,message)=>{if(!condition)throw Error(message)}, elements=new Map();
  const selectIds=['construction','metric','point','profile','run-choice','implementation'];
  const get=id=>{if(!elements.has(id))elements.set(id,new Element(selectIds.includes(id)?'select':'div'));return elements.get(id)};
  const buttons=['communication','computation','correctness','security'].map(view=>{const e=new Element('button');e.dataset.view=view;return e});
  const document={getElementById:get,createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),createTextNode:text=>({textContent:text}),querySelectorAll:()=>buttons};
  const duration={n:100,median:2000,q1:1800,q3:2200,min:1000,max:3000,mean:2000};
  const identity={id:'reference-v1',sha256:'implementation-a'};
  const native={implementation:identity,comparison_profile:'native',record:'evidence/test.json',status:'measured',computation:{},first_call:{},memory_components:{},executable_footprint:{binary_file_bytes:2048},clock_observations:[],initialization_ns:[1000,5000,4000,3000,2000]};
  for(const op of ['keygen','encapsulate','decapsulate']){
    native.computation[op]={complete:true,duration_ns:duration};native.first_call[op]={complete:true,duration_ns:duration};
    for(const method of ['rss','stack','rss-baseline'])native.memory_components[op+':'+method]={complete:true,values:{max:4096}};
  }
  const point={scheme:'ml-kem',release:'fips203-oqs016-v1',configuration:'a'.repeat(64),parameters:{parameter_set:'ML-KEM-512'},sizes_bytes:{public_key:800,ciphertext:768,private_key:1632},setup:{delivery_bytes:0,description:'Fixture'},correctness:{status:'claim',claim:{scope:'fixture'}},definition:'schemes/fixture.json',native:[native],memory:[{comparison_profile:'massif',record:'memory/fixture.json',operations:Object.fromEntries(['keygen','encapsulate','decapsulate'].map(op=>[op,{planned:2,measured:2,max_observed_bytes:1234}]))}]};
  const second=JSON.parse(JSON.stringify(point));second.configuration='b'.repeat(64);second.native[0].computation.decapsulate={complete:false,duration_ns:null};second.memory[0].operations.keygen.measured=1;
  point.memory[0].implementation=identity;second.memory[0].implementation=identity;
  const alternative=JSON.parse(JSON.stringify(native));alternative.implementation={id:'alternative-v1',sha256:'implementation-b'};alternative.record='evidence/alternative.json';
  for(const op of ['keygen','encapsulate','decapsulate'])alternative.computation[op].duration_ns={...duration,median:4000,q1:3800,q3:4200};
  point.native.push(alternative);
  const bundle={resource_sha256:'0'.repeat(64),configurations:[point,second],coverage:[{scheme:point.scheme,release:point.release}],routes:[],profiles:{native:{kind:'native',method:{id:'serialized-native-honest-v2'},environment:{os:'Linux',cpu:'Fixture'},sampling:{workers:5,trials:20},identified:true},massif:{kind:'memory',method:{id:'massif'},environment:{os:'Linux',cpu:'Fixture'},instrument:{version:'Fixture'}}}};
  bundle.implementations={'implementation-a':{id:'reference-v1'},'implementation-b':{id:'alternative-v1'}};
  bundle.implementation_catalogue={'ml-kem/fips203-oqs016-v1':{default:'implementation-a',implementations:['implementation-a','implementation-b']}};
  bundle.link_mode='relative';bundle.workflow={status:'complete-with-unavailable',outcomes:[{configuration:point.configuration,native:{status:'measured'},rss:{status:'measured'},stack:{status:'unavailable',reason:'Fixture'},massif:{status:'unavailable',reason:'Fixture'}}]};
  get('resource-data').textContent=JSON.stringify(bundle);get('reuse').value='5';
  const api=new Function('document',source+'\nreturn {values,setView,setProfiles,render,short,coordinate,pinComparison,compareVectors,sourceLink,points:()=>points};')(document);
  assert(api.sourceLink('runs/example/record.json')==='./runs/example/record.json','Portable evidence links stay inside the bundle');
  assert(get('workflow-note').children.length>0,'Unavailable collection outcomes are visible');
  assert(JSON.stringify(api.values(api.points()[0]))==='[800,768]','Complete encodings');
  get('metric').value='delivery';api.render();
  assert(api.values(api.points()[0]).map(String).join(',')==='1568,768,4640','Fresh, cached and reused delivery');
  get('reuse').value='2.5';get('reuse').events.input();assert(get('reuse').value==='2','Reuse count must be an integer');
  get('reuse').value='0';get('reuse').events.input();assert(get('reuse').value==='1','Reuse lower bound');
  assert(api.coordinate(9007199254740992n)===null,'Do not plot inexact huge integers');
  assert(api.short(100)==='100','Axis label must retain integer trailing zeros');
  api.setView('computation');assert(api.values(api.points()[0]).every(x=>x===2),'Nanosecond-to-microsecond conversion');
  assert(api.values(api.points()[1])[2]===null,'Incomplete runtime is missing, not zero');
  get('metric').value='heap';api.setProfiles();api.render();assert(api.values(api.points()[0])[0]===1234,'Coherent memory value');assert(api.values(api.points()[1])[0]===null,'Incomplete instrument schedule is a gap');
  get('metric').value='initialization';api.setProfiles();api.render();assert(api.values(api.points()[0])[0]===3,'Worker initialization median and unit');
  get('run-choice').value='1';assert(api.values(api.points()[0])[0]===null,'Missing record is not replaced by another run');
  get('metric').value='stack8m';api.setProfiles();api.render();assert(api.values(api.points()[0]).every(x=>x===null),'Absent wide-stack evidence is not replaced by legacy stack values');
  get('metric').value='time';api.setProfiles();api.render();api.pinComparison('a');
  get('implementation').value='implementation-b';get('implementation').events.change();
  assert(api.values(api.points()[0]).every(x=>x===4),'Selected implementation has its own measurements');
  assert(api.values(api.points()[1]).every(x=>x===null),'Missing implementation does not borrow another implementation record');
  api.pinComparison('b');assert(get('comparison-result').textContent.startsWith('A dominates'),'Pinned candidates use the selected implementation and preserve A');
  const keys=['public_key_bytes','encapsulate_ns'],a={public_key_bytes:10,encapsulate_ns:20},b={public_key_bytes:11,encapsulate_ns:19};
  assert(api.compareVectors(a,b,keys,'p','p').result==='tradeoff','Different strengths are a tradeoff');
  assert(api.compareVectors(a,b,keys,'p','q').result==='incomparable-profiles','Do not rank unmatched machines or workloads');
  assert(api.compareVectors(a,{public_key_bytes:11},keys,'p','p').result==='incomplete','Missing comparison metric blocks dominance');
  assert(api.compareVectors({public_key_bytes:{type:'integer',decimal:String(2n**60n)}},{public_key_bytes:{type:'integer',decimal:String(2n**60n+1n)}},['public_key_bytes'],'p','q').result==='a-dominates','Exact integer comparison survives beyond 2^53');
  api.setView('correctness');api.setView('security');
  return 'Dashboard model checks passed; browser visual review is separate.';
}
if(typeof module!=='undefined')module.exports=checkDashboard;
if(typeof require!=='undefined'&&require.main===module){const fs=require('fs');const html=fs.readFileSync(process.argv[2],'utf8');const source=html.split('</script><script>')[1].split('</script>')[0];console.log(checkDashboard(source));}
