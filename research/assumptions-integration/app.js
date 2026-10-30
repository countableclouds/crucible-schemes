(() => {
  'use strict';
  const data = window.CRUCIBLE_PREVIEW_DATA, model = window.CrucibleEvidencePreview;
  const main = document.getElementById('content'), records = data.records;
  const state = {stages: {mlkem:1,hqc:1,rsa:1}, operation:'encapsulate', measure:'time', accepted:new Set(), expanded:null, drafts:[]};
  const ops = {keygen:'Key generation', encapsulate:'Encapsulation', decapsulate:'Decapsulation'};
  let observers = [], draftCounter = 0;
  const e = (tag, text, cls) => { const n=document.createElement(tag); if(text!==undefined)n.textContent=text; if(cls)n.className=cls; return n; };
  const append = (n,...children) => { children.filter(Boolean).forEach(c=>n.append(c)); return n; };
  const link = (text,href,cls) => {const a=e('a',text,cls);a.href=href;return a;};
  const button = (text,fn,cls='ev-button-link') => {const b=e('button',text,cls);b.type='button';b.addEventListener('click',fn);return b;};
  const tag = (text,kind='') => e('span',text,'ev-tag '+kind);
  const p = (text,cls) => e('p',text,cls);
  const scheme = id => data.schemes.find(s=>s.id===id) || data.schemes[0];
  const stage = s => s.stages.find(r=>r.stage===state.stages[s.id]) || s.stages[0];
  const claimUrl = r => '#claim/'+r.id;
  const short = n => Number(n).toLocaleString('en-US',{maximumFractionDigits:2,maximumSignificantDigits:5});
  const fieldName = kind => ({'kem-attack':'Attack-cost bound','correctness':'Honest correctness','security-template':'Scheme security','security-reduction':'Security reduction','hypothesis':'Unproved premise','open-hypothesis':'Open hardness hypothesis','lemma':'Mathematical lemma'})[kind];
  const status = r => r.kind==='hypothesis'?'Unproved premise':r.kind==='open-hypothesis'?'Inputs not supplied':r.kind==='security-template'?'Incomplete argument':r.routes.some(a=>a.assumed.length)?'Conditional · review pending':'Supplied argument · review pending';
  const superscript = text => String(text).replace(/[0-9-]/g,c=>({'0':'⁰','1':'¹','2':'²','3':'³','4':'⁴','5':'⁵','6':'⁶','7':'⁷','8':'⁸','9':'⁹','-':'⁻'})[c]);
  function resultText(r) {
    if(!r)return 'No result supplied';
    if(r.kind==='kem-attack')return r.computed.numeric?short(r.computed.log2_gates_upper_bound)+' log₂ gates':'Below the comparison success target';
    if(r.kind==='correctness')return r.value.failure_upper_bound.numerator==='0'?'Perfect agreement · δ = 0':'Failure probability ≤ 2'+superscript('-'+Math.round(model.correctnessExponent(r)));
    if(r.kind==='security-template'||r.kind==='open-hypothesis')return 'Numerical security guarantee not supplied';
    if(r.kind==='security-reduction')return 'A conditional route from inversion hardness';
    return fieldName(r.kind);
  }
  function crumbs(items) {
    const nav=e('nav',undefined,'preview-crumbs');nav.setAttribute('aria-label','Breadcrumb');
    items.forEach(([text,href],i)=>{if(i)nav.append(e('span','/'));nav.append(href?link(text,href):e('span',text));});return nav;
  }
  function head(eyebrow,title,intro,action) {
    const h=e('div',undefined,'preview-heading');append(h,append(e('div'),p(eyebrow,'eyebrow'),e('h1',title),intro?p(intro):null));
    if(action)h.append(append(e('div',undefined,'heading-actions'),action));return h;
  }
  function selector(label,options,value,onchange,id) {
    const wrap=e('label');wrap.append(e('span',label));const select=e('select');if(id)select.id=id;
    options.forEach(([v,t])=>{const o=e('option',t);o.value=v;select.append(o);});select.value=String(value);
    select.addEventListener('change',()=>{onchange(select.value);render(id);});wrap.append(select);return wrap;
  }
  function stageControl(s) {
    return append(e('div',undefined,'preview-stage-row'),selector('Selected stage',s.stages.map(r=>[r.stage,r.label]),state.stages[s.id],v=>state.stages[s.id]=Number(v),'stage-choice'),p('Same configuration across this scheme’s views · stages are specific to this construction','stage-caption'));
  }
  function svg(tag,attrs={},text) { const n=document.createElementNS('http://www.w3.org/2000/svg',tag);Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,v));if(text!==undefined)n.textContent=text;return n; }
  function plot(parent,s,metric,unit) {
    const box=e('div',undefined,'preview-plot');parent.append(box);
    const draw=()=>{
      if(!box.isConnected)return;box.replaceChildren();
      const points=s.stages.map(row=>({row,value:model.point(row,metric,state.operation,records,state.accepted)}));
      const known=points.filter(p=>p.value!==null&&Number.isFinite(p.value));
      if(!known.length){const empty=append(e('div',undefined,'preview-empty'),e('strong',metric==='attack'?'No attack curve in this preview':'No bounds under this selection'),p(metric==='attack'?'Open the scheme’s evidence to inspect the available arguments.':'Select both stated premises to explore the conditional correctness curve.'));box.append(empty);return;}
      const width=Math.max(250,box.clientWidth),height=215,left=48,right=14,top=25,bottom=39;
      const max=Math.max(1,...known.map(p=>p.value)),x=n=>s.stages.length===1?width/2:left+(n-1)/(s.stages.length-1)*(width-left-right),y=v=>height-bottom-v/max*(height-top-bottom);
      const chart=svg('svg',{viewBox:`0 0 ${width} ${height}`,role:'img','aria-label':unit+' by stage'});
      append(chart,svg('title',{},unit+' by stage'),svg('desc',{},`${known.length} supplied values. Gaps remain where a result is absent or excluded. Select a point or use the stage selector.`));
      chart.append(svg('text',{x:left,y:13,class:'plot-text'},unit));
      for(let i=0;i<4;i++){const v=max*i/3;chart.append(svg('line',{x1:left,x2:width-right,y1:y(v),y2:y(v),class:'plot-grid'}));chart.append(svg('text',{x:left-8,y:y(v)+4,'text-anchor':'end',class:'plot-text'},v>=10000?short(v/1000)+'k':short(v)));}
      chart.append(svg('path',{d:`M${left} ${top}V${height-bottom}H${width-right}`,class:'plot-axis'}));
      for(const n of [...new Set([1,Math.ceil(s.stages.length/2),s.stages.length])])chart.append(svg('text',{x:x(n),y:height-20,'text-anchor':'middle',class:'plot-text'},String(n)));
      chart.append(svg('text',{x:(left+width-right)/2,y:height-3,'text-anchor':'middle',class:'plot-text'},'Stage'));
      let path='',connected=false;for(const point of points){if(point.value===null){connected=false;continue;}path+=`${connected?'L':'M'}${x(point.row.stage)} ${y(point.value)} `;connected=true;}chart.append(svg('path',{d:path,class:'plot-line'}));
      known.forEach(point=>{
        const g=svg('g',{role:'button',tabindex:'0','aria-label':`Stage ${point.row.stage}: ${short(point.value)} ${unit}`});
        const chosen=point.row.stage===state.stages[s.id];g.append(svg('circle',{cx:x(point.row.stage),cy:y(point.value),r:chosen?5:3.5,class:'plot-dot'+(chosen?' selected':'')}));
        g.append(svg('circle',{cx:x(point.row.stage),cy:y(point.value),r:10,class:'plot-hit'}));g.append(svg('title',{},`${point.row.label} · ${short(point.value)} ${unit}`));
        const pick=()=>{state.stages[s.id]=point.row.stage;if(metric==='attack')state.expanded=point.row.attack;render('stage-choice');};g.addEventListener('click',pick);g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();pick();}});chart.append(g);
      });box.append(chart);
    };
    const observer=new ResizeObserver(draw);observer.observe(box);observers.push(observer);requestAnimationFrame(draw);
  }
  function premiseLinks(r) {
    const list=e('div');const route=r.routes[0];
    if(!route?.premises.length)return p('No additional unproved premises are declared. The supplied reasoning still awaits independent review.');
    route.premises.forEach(dep=>{const item=records[dep.statement.id];if(!item)return;const row=e('div',undefined,'preview-premise-row');append(row,link(item.title,claimUrl(item)),p(dep.mode==='derived'?'Derived by a separate argument.':'Assumed by this argument; not independently established.'),tag(dep.mode==='derived'?'Derived statement':'Unproved premise',dep.mode==='assumed'?'conditional':''));list.append(row);});return list;
  }
  function resourceCard(s,id) {
    const row=stage(s),metric=id==='compute'?state.measure:id==='security'?'attack':id;
    const title={public:'Public-key size',cipher:'Ciphertext size',compute:'Computation & memory',security:'Security'}[id];
    const card=e('article',undefined,'overview-card');const heading=e('div',undefined,'overview-card-heading');
    append(heading,e('h2',title),tag(id==='security'?(s.stages.some(row=>row.attack)?'Supplied attack bound':'Not supplied here'):id==='compute'?'Repo measured':'Exact encoding',id==='security'?'supplied':''));card.append(heading);
    if(id==='compute'){const controls=e('div',undefined,'preview-controls');append(controls,selector('Measure',[['time','Runtime'],['ram','Peak heap + stack']],state.measure,v=>state.measure=v,'measure-choice'),selector('Operation',Object.entries(ops),state.operation,v=>state.operation=v,'operation-choice'));card.append(controls);}
    const unit={public:'Bytes',cipher:'Bytes',time:'Microseconds',ram:'Bytes',attack:'Attack budget (log₂ gates)'}[metric];plot(card,s,metric,unit);
    const value=model.point(row,metric,state.operation,records,state.accepted),point=e('div',undefined,'preview-point-row');
    const valueBox=e('div');append(valueBox,e('strong',value===null?'No qualifying value':short(value)+' '+({public:'bytes',cipher:'bytes',time:'µs',ram:'bytes',attack:'log₂ gates'}[metric])),e('small',row.label));point.append(valueBox);
    if(id==='security'){
      const r=records[row.attack];if(r)point.append(button(r.computed.numeric?'Why this value?':'Why is this excluded?',()=>{state.expanded=state.expanded===r.id?null:r.id;render();}));
      else point.append(link('View evidence →','#evidence/'+s.id+'/security','ev-button-link'));
      card.append(point,p('Finite classical attack budget at ≥ 75% game win. An upper bound from an attack, not a security guarantee.','preview-card-note'));
      if(r&&state.expanded===r.id){const detail=e('div',undefined,'preview-point-detail');append(detail,tag(status(r),'supplied'),p(r.computed.numeric?'The specified attacker enumerates the possible derived keys and tests whether the challenge key is among them.':'This attack’s supplied success guarantee does not reach the comparison threshold at this configuration.'),p(r.computed.numeric?'No extra probabilistic assumption is needed; the support lemma and operation count still need review.':'Excluding this result does not imply that the scheme is secure.'),link('Read the argument and its evidence →',claimUrl(r)));card.append(detail);}
      card.append(append(e('div',undefined,'preview-card-footer'),link('Scheme security assumptions','#evidence/'+s.id+'/security'),link('Honest correctness','#evidence/'+s.id+'/correctness')));
    }else{
      card.append(point,p(metric==='time'?`Warm median · ${row.times[state.operation].samples} observations · Linux ARM64 virtual machine` :metric==='ram'?'Maximum observed heap + stack in one Massif snapshot · two runs · instrumented Linux worker':id==='public'?'Recipient public key, in the construction’s exact serialized encoding.':'Encapsulation ciphertext, in the construction’s exact serialized encoding.','preview-card-note'));
      const details=e('details',undefined,'preview-point-detail');details.append(e('summary','Values, method & source'));
      if(id==='public'||id==='cipher')append(details,p(`Fresh primitive exchange: ${row.communication.fresh_exchange_bytes} bytes. With recipient key/setup cached: ${row.communication.cached_exchange_bytes} bytes.`),p('Certificates, transport framing and negotiation are outside this primitive profile.'));
      else append(details,p(metric==='time'?'Identified native reference worker. Startup is excluded; CPU frequency and background load are not isolated. No constant-time claim is made.':'Heap and stack are measured together. This is an observed instrumented peak, not total process RSS or an all-input mathematical RAM upper bound.'),p('Comparison profile: '+(metric==='time'?data.source.timing_profile:data.source.memory_profile),'preview-mono'));
      details.append(link('Open repository resource export ↗','../resources.json'));card.append(details);
    }return card;
  }
  function overview(s) {
    const view=e('section');append(view,crumbs([['All schemes','#schemes'],[s.title]]),head(s.stages.length+' research stages',s.title,s.intro+' These are research configurations, not a production security recommendation.',link('Evidence & assumptions →','#evidence/'+s.id+'/attacks','button button-primary')),stageControl(s));
    const grid=e('div',undefined,'overview-graphs preview-resources');['public','cipher','compute','security'].forEach(id=>grid.append(resourceCard(s,id)));view.append(grid);main.append(view);
  }
  function catalogue() {
    const view=e('section');append(view,crumbs([['Schemes']]),head('Shared cryptographic scrutiny','Schemes','Three actual research families demonstrate how the proposed evidence pages connect to the existing resource graphs.'));
    const table=e('table',undefined,'preview-table'),thead=e('thead'),tr=e('tr');['KEM','Evidence in this preview','Configurations'].forEach(t=>tr.append(e('th',t)));thead.append(tr);table.append(thead);
    const body=e('tbody');data.schemes.forEach(s=>{const row=e('tr'),name=e('td');append(name,link(s.title,'#scheme/'+s.id),e('small',s.release));append(row,name,e('td',({mlkem:'Attack cost → argument',hqc:'Correctness → two shared conjectures',rsa:'Security reduction ↔ agreement lemma'})[s.id]),e('td',String(s.stages.length)));body.append(row);});table.append(body);view.append(table);main.append(view);
  }
  function evidenceRow(r,description) {
    const row=e('div',undefined,'preview-evidence-row');const body=e('div');append(body,append(e('h3'),link(r.title,claimUrl(r))),tag(status(r),r.routes.some(a=>a.assumed.length)||r.kind==='hypothesis'?'conditional':'supplied'),p(description||resultText(r)));append(row,body,link(r.kind.includes('hypothesis')?'Read premise →':'Read argument →',claimUrl(r),'row-link'));return row;
  }
  function policy() {
    const box=e('section',undefined,'preview-policy');box.append(e('h3','Explore the conditional bounds'));
    for(const [id,label] of [['hqc-finite-xof-transfer-v1','Use the finite-seed expansion premise'],['hqc-correlated-noise-domination-v1','Use the correlated-tail premise']]){
      const r=records[id],wrap=e('div',undefined,'preview-check'),input=e('input');input.type='checkbox';input.id='select-'+id;input.checked=state.accepted.has(r.ref.sha256);
      input.addEventListener('change',()=>{input.checked?state.accepted.add(r.ref.sha256):state.accepted.delete(r.ref.sha256);render(input.id);});const labelNode=e('label',label);labelNode.htmlFor=input.id;append(wrap,input,labelNode,link('Read premise',claimUrl(r)));box.append(wrap);
    }
    box.append(p('Selecting a premise changes this view. It does not establish the premise or change its review status.'));return box;
  }
  function hub(s,tab) {
    if(!['attacks','security','correctness'].includes(tab))tab='attacks';const view=e('section');append(view,crumbs([['Schemes','#schemes'],[s.title,'#scheme/'+s.id],['Evidence & assumptions']]),head(s.title,'Evidence & assumptions','The arguments behind the numbers, the premises they use, and the questions still open.'));
    const tabs=e('nav',undefined,'preview-tabs');tabs.setAttribute('aria-label','Evidence type');for(const [id,label]of[['attacks','Attack estimates'],['security','Scheme security'],['correctness','Honest correctness']]){const a=link(label,'#evidence/'+s.id+'/'+id);if(tab===id)a.setAttribute('aria-current','page');tabs.append(a);}view.append(tabs,stageControl(s));
    const selected=stage(s),rid=selected[tab==='attacks'?'attack':tab],r=records[rid];
    if(tab==='attacks'){
      const n=s.stages.filter(row=>records[row.attack]?.computed.numeric).length;
      view.append(append(e('div',undefined,'preview-callout'),p(n?`${n} stages have a qualifying bound from the selected attack. Every displayed point names its finite budget, success guarantee, model and reasoning.`:'No attack bounds for this construction are included in this focused preview. That is a coverage gap, not a claim of security.')));
      if(r)view.append(evidenceRow(r));
      view.append(append(e('div',undefined,'preview-section-head'),e('h2','What a point means')),
        p('There exists this specified attacker, succeeding with at least the declared probability by this finite budget. A smaller attack budget is stronger evidence against a scheme; it is not a proof that no better attack exists.'));
    }else if(tab==='correctness'){
      if(s.id==='hqc')view.append(policy());
      if(r){
        const grid=e('div',undefined,'preview-evidence-grid'),left=e('div');
        append(left,append(e('div',undefined,'preview-section-head'),e('h2','Honest disagreement'),e('span',s.stages.filter(row=>model.available(records[row.correctness],state.accepted)).length+' results in this view')));
        if(r.value.failure_upper_bound.numerator==='0')left.append(append(e('div',undefined,'preview-callout'),e('h3','Perfect agreement: δ = 0'),p('The supplied arithmetic argument covers every registered RSA stage, conditioned on successful generation. Zero is not plotted as a finite negative logarithm.')));
        else plot(left,s,'correctness','−log₂(failure upper bound)');
        const aside=e('div');append(aside,evidenceRow(r),p('Fresh honest setup, keys and encapsulation; average agreement. Generation aborts and executable conformance are separate.','preview-card-note'));append(grid,left,aside);view.append(grid);
      }else view.append(append(e('div',undefined,'preview-callout'),p('No correctness record for this selected construction is included in this focused integration preview. Existing results elsewhere in the repository are not replaced by this view.')));
      if(s.id==='hqc'){view.append(append(e('div',undefined,'preview-section-head'),e('h2','Shared assumptions'),e('span','Each is used by 66 correctness results')));view.append(evidenceRow(records['hqc-finite-xof-transfer-v1'],'Connects concrete finite-seed expansion to ideal streams.'),evidenceRow(records['hqc-correlated-noise-domination-v1'],'Connects the correlated decoder tail to the exact model calculation.'));}
    }else{
      if(r){view.append(append(e('div',undefined,'preview-callout'),e('strong','A reduction is supplied; a numerical guarantee is not.'),p('The argument uses an idealized KDF and a precisely defined RSA inversion problem. The inversion cap, full reduction cost and concrete-hash connection remain open.')),evidenceRow(r));const args=records[r.routes[0].premises[0].statement.id];view.append(append(e('div',undefined,'preview-section-head'),e('h2','Read the supporting statements')),premiseLinks(r));}
      else view.append(append(e('div',undefined,'preview-callout'),e('strong','A scheme-security argument has not been instantiated here.'),p('An attack estimate does not prove security. A contribution can supply a precise underlying problem, a reduction and the scope in which it applies.')),link('Write a research note →','#new/general','button button-quiet'));
    }view.append(append(e('div',undefined,'preview-section-head'),e('h2','Related research notes')),noteLinks(s.id));main.append(view);
  }
  function notesFor(key) {return data.notes.filter(n=>records[n.about.id]?.where.some(w=>w.scheme===key));}
  function noteLinks(key) {
    const box=e('div');notesFor(key).forEach(n=>{const item=e('div',undefined,'preview-note-link');append(item,link(n.title,'#note/'+n.id),p(n.status));box.append(item);});
    state.drafts.filter(n=>n.scheme===key).forEach(n=>box.append(append(e('div',undefined,'preview-note-link'),link(n.title,'#draft/'+n.id),p('Local draft · '+n.relation+' · not published or reviewed'))));return box;
  }
  function defaultMeaning(r) {
    if(r.reading)return r.reading.meaning;
    const where=r.where[0];
    if(r.kind==='kem-attack')return 'Enumerating the possible derived keys gives a finite attack budget and an explicit game-win guarantee at this parameter setting.';
    if(r.kind==='correctness'&&where.scheme==='hqc')return 'The model’s exact calculation bounds honest disagreement at this configuration, provided both named transfer conjectures hold.';
    if(r.kind==='correctness')return 'Honest decapsulation reconstructs exactly the encapsulated integer; the same deterministic key derivation input yields the same key.';
    if(r.kind==='security-template')return 'A KEM distinguisher in an idealized model can be turned into an RSA inverter. An applicable inversion-hardness bound would then limit the distinguisher.';
    if(r.kind==='security-reduction')return 'The supplied simulator turns a bounded classical KEM distinguisher into an inverter, with an explicit prechallenge-query loss.';
    if(r.kind==='open-hypothesis')return 'This is the simpler hardness statement the security argument needs. Its distribution, resource budget and numerical success cap have not been filled in.';
    return r.assertion;
  }
  function reasoning(r) {
    const steps=r.kind==='kem-attack'?['Enumerate all messages in the construction’s finite message space and derive each candidate key.','Compare the challenge key with that support. A real key is always in it; an independent uniform key is in it with a bounded probability.','Count the complete specified circuit and retain the exact game-win guarantee. Only configurations reaching the comparison threshold enter this curve.']:
      r.kind==='correctness'&&r.where[0].scheme==='hqc'?['State the fresh honest experiment, including its generation-success conditioning.','Use the finite-expansion conjecture to pass to ideal expansion streams, then the correlated-tail conjecture to reach the calculator’s majorant.','Compute the majorant with exact rational arithmetic and round the failure bound upward. The arithmetic does not establish either conjecture.']:
      r.kind==='correctness'||r.kind==='lemma'?['Certified distinct prime factors and the inverse-exponent condition give the required algebraic setup.','Fermat’s theorem, the zero cases and the Chinese remainder theorem recover every residue, including nonunits.','Honest parties therefore produce identical framed KDF inputs. Determinism suffices for agreement; hash-security assumptions are not needed.']:
      ['Replace the complete framed KDF with an ideal random oracle, explicitly defining a different model.','Simulate oracle responses using public RSA operations and consistent lazy tables. A query for the challenge root yields an inverter; prechallenge ciphertext guesses contribute a separate loss.','Apply an inversion cap only if it covers the whole simulator’s resources and exact key distribution. Numerical hardness, gate overhead and concrete-hash transfer remain separate obligations.'];
    const list=e('ol',undefined,'preview-reasoning');steps.forEach(text=>list.append(e('li',text)));return list;
  }
  function openQuestions(r) {
    if(r.reading)return r.reading.uncertainty;
    if(r.kind==='kem-attack')return 'The supplied support and complete circuit-count arguments await independent review. This is a reduced research construction, not a standardized ML-KEM parameter set.';
    if(r.kind==='lemma')return 'This is an arithmetic statement. It does not establish inversion hardness or certify a compiled implementation.';
    if(r.kind==='correctness')return r.where[0].scheme==='hqc'?'Both transfer conjectures remain unproved. Arithmetic within the model does not establish the model’s applicability; generation aborts and executable conformance remain separate.':'Independent review, generation-abort probability and conformance of compiled implementations are separate from this mathematical statement.';
    return 'A complete quantitative resource ledger, an applicable hardness cap and concrete-hash transfer have not been supplied.';
  }
  function exact(r) {
    const d=e('details',undefined,'preview-exact');append(d,e('summary','Exact statement, scope & revision'),p(r.assertion),e('h3','Quantifiers'),p(r.quantifiers),e('h3','Mathematical model'),p(data.definitions[r.scope.model.id].definition.id||r.scope.model.id),e('h3','Immutable reference'),p(r.ref.id+' @ '+r.ref.sha256,'preview-mono'),e('h3','Scope'),p(r.scope.protocols.length+' exact protocol revision'+(r.scope.protocols.length===1?'':'s')+'.'),e('pre',JSON.stringify({scope:r.scope,value:r.value},null,2),'preview-raw'),link('Inspect the source bundle ↗','../assumptions-draft/bundle.json'));return d;
  }
  function reader(r) {
    const s=scheme(r.where[0].scheme),view=e('section',undefined,'preview-reader');
    const routeKind=r.kind==='kem-attack'?'attacks':r.kind==='correctness'||r.id.startsWith('hqc-')?'correctness':'security';
    append(view,crumbs([['Schemes','#schemes'],[s.title,'#scheme/'+s.id],['Evidence & assumptions','#evidence/'+s.id+'/'+routeKind],[fieldName(r.kind)]]));
    const top=e('header',undefined,'preview-reader-top');append(top,append(e('div',undefined,'preview-reader-tags'),tag(fieldName(r.kind)),status(r)!==fieldName(r.kind)?tag(status(r),r.kind==='hypothesis'||r.kind==='open-hypothesis'?'conditional':'supplied'):null),e('h1',r.title),p(defaultMeaning(r),'reader-lead'));view.append(top);
    const grid=e('div',undefined,'preview-reader-grid'),body=e('div',undefined,'preview-reader-main'),aside=e('aside',undefined,'preview-reader-aside');
    if(['kem-attack','correctness','security-template'].includes(r.kind)){const box=e('div',undefined,'preview-result');append(box,e('strong',resultText(r)),p(r.kind==='kem-attack'?'Finite classical single-target KEM experiment · comparison threshold 75%':r.kind==='correctness'?'Fresh honest agreement, conditioned on successful generation':'Idealized-KDF model · no concrete numerical security lower bound'));if(r.kind==='kem-attack')box.append(p('Exact finite budget: '+BigInt(r.computed.total_gates_upper_bound).toLocaleString('en-US')+' gate equivalents.','preview-mono'));body.append(box);}
    if(r.kind==='hypothesis'||r.kind==='open-hypothesis'){
      if(defaultMeaning(r)!==r.assertion)append(body,e('h2','What is being assumed'),p(r.assertion));
      append(body,e('h2','Why this matters'),p(r.reading?.why||'This premise is the unproved input to a particular argument. Naming it makes that uncertainty inspectable and reusable.'),e('h2','What supports it'),p(r.reading?.known||'The problem and quantifier direction are explicit. No numerical hardness estimate is supplied.'),e('h2','What remains open'),p(r.reading?.uncertainty||'The distribution, solver/resource class, budget and success cap must be supplied before this template can support a numerical result.'));
      if(r.kind==='open-hypothesis')body.append(e('pre',JSON.stringify(r.value.parameters,null,2),'preview-raw'));
    }else{
      append(body,e('h2','The argument'),reasoning(r),e('h2','Statements used by this argument'),premiseLinks(r),e('h2','What remains open'),p(openQuestions(r)));
      if(r.routes.length)body.append(link('Question this reasoning →','#new/'+r.id+'/argument','ev-button-link'));
    }
    append(body,e('h2','How to challenge it'),p(r.reading?.challenge||(r.kind==='correctness'?'Identify the exact parameter setting, distribution and event. A rigorously contradictory failure probability challenges this bound; an implementation bug and a specification error are different findings.':'Point to the exact inference, resource count, distribution binding or hardness premise that may fail, and supply evidence in that scope.')),link('Write a note about this statement →','#new/'+r.id,'ev-button-link'),exact(r));
    append(body,e('h2','Research notes'),noteLinks(s.id));
    if(r.used_by.length){append(body,e('h2','Used by '+r.used_by.length+' other conclusions'),p('These are dependency links to exact revisions. Rejection of this premise would remove these routes; another argument could still support a conclusion.'));
      r.used_by.slice(0,4).forEach(id=>body.append(append(e('div',undefined,'preview-premise-row'),link(records[id].title,claimUrl(records[id])),p(resultText(records[id])))));
      if(r.used_by.length>4){const more=e('details',undefined,'preview-exact');more.append(e('summary','Show all '+r.used_by.length+' dependent conclusions'));r.used_by.slice(4).forEach(id=>more.append(append(e('p'),link(records[id].title,claimUrl(records[id])))));body.append(more);}
    }
    const context=e('section');append(context,e('h2','In this scheme'),link(s.title,'#scheme/'+s.id),p(r.scope.protocols.length===1?'Stage '+r.where[0].stage+' · exact parameter revision':r.scope.protocols.length+' parameter configurations'),link('Back to '+(routeKind==='correctness'?'correctness':routeKind==='attacks'?'attack estimates':'scheme security'),'#evidence/'+s.id+'/'+routeKind));aside.append(context);
    if(r.kind==='hypothesis'&&r.id.startsWith('hqc-')){const impact=e('section');append(impact,e('h2','Effect on the graph'),p('66 conditional correctness results need this premise. Both HQC premises must be selected to display them.'),link('Explore the conditional curve →','#evidence/hqc/correctness'));aside.append(impact);}
    const actions=e('section');append(actions,e('h2','Contribute evidence'),link('Challenge this statement','#new/'+r.id,'button button-quiet'),p('A challenge is a research note. It does not automatically change the graph or review status.'));aside.append(actions);
    if(r.routes[0]){const source=e('section'),path=r.routes[0].reasoning.path;append(source,e('h2','Sources & provenance'));if(r.value.attack_argument)source.append(link('Attack argument ↗','https://github.com/countableclouds/crucible-schemes/blob/1e3d4b68acf5c31f575b69f7d99205a592b6e362/'+r.value.attack_argument.path));append(source,link(r.kind==='kem-attack'?'Cost-model conversion ↗':'Argument in the repository ↗','https://github.com/countableclouds/crucible-schemes/blob/1e3d4b68acf5c31f575b69f7d99205a592b6e362/'+path),p('Supplied argument. No independent acceptance is attached to this revision.'));aside.append(source);}
    append(grid,body,aside);view.append(grid);main.append(view);
  }
  function notebook() {
    const view=e('section');append(view,crumbs([['Research notebook']]),head('Research notebook','Notes','Readable arguments, assumptions and evidence. A note can support or challenge an exact statement without becoming a verdict.',link('New note','#new/general','button button-primary')));
    const tabs=e('nav',undefined,'preview-tabs');const a=link('Notes','#notes');a.setAttribute('aria-current','page');tabs.append(a);view.append(tabs);
    data.notes.forEach(note=>{const row=e('div',undefined,'preview-evidence-row');append(row,append(e('div'),append(e('h3'),link(note.title,'#note/'+note.id)),tag('Research argument'),p(note.status)),link('Read note →','#note/'+note.id,'row-link'));view.append(row);});
    state.drafts.forEach(note=>{const row=e('div',undefined,'preview-evidence-row');append(row,append(e('div'),append(e('h3'),link(note.title,'#draft/'+note.id)),tag('Local draft','conditional'),p(note.relation+' · '+(note.aboutTitle||'new research statement'))),link('Read draft →','#draft/'+note.id,'row-link'));view.append(row);});main.append(view);
  }
  function noteReader(note,local=false) {
    const view=e('section',undefined,'preview-note-body');append(view,crumbs([['Research notebook','#notes'],[local?'Local draft':'Research note']]),tag(local?'Local draft · not published':'Repository research note',local?'conditional':''),e('h1',note.title),p(local?'Saved only in this open preview. No review decision has been created.':note.status,'preview-meta'));
    if(note.about){const r=records[note.about.id]||records[note.statementId];if(r){const box=e('div',undefined,'preview-callout');append(box,p((local?note.relation:'Explains')+' · '+(local&&note.aboutType==='argument'?'argument for ':'statement: ')),link(r.title,claimUrl(r)),p('Exact reference: '+note.about.id+' @ '+note.about.sha256.slice(0,16)+'…','preview-mono'));view.append(box);}}
    if(local){for(const [title,text]of[['Claim or question',note.claim],['Reasoning and evidence',note.reasoning],['Scope and assumptions',note.scope]])append(view,e('h2',title),p(text||'Not supplied.'));view.append(append(e('div',undefined,'preview-callout'),p('This note is linked as evidence about its target. It has not refuted the target, supplied a proof, or changed any graph.')));}
    else {
      const blocks=note.body.split(/\n\s*\n/);blocks.forEach((block,i)=>{if(i===0)return;const lines=block.trim().split('\n');if(lines.length===2&&/^[-=]+$/.test(lines[1]))view.append(e('h2',lines[0]));else view.append(p(block.replace(/([^\n])\n([^\n])/g,'$1 $2')));});
      append(view,link('Inspect the exact source text ↗','../../'+note.path),e('h2','Continue the discussion'),link('Write a related note →','#new/'+note.about.id,'button button-quiet'));
    }main.append(view);
  }
  function composer(id,aboutType) {
    const target=records[id],isArgument=aboutType==='argument'&&target?.routes.length;
    const about=target?(isArgument?target.routes[0].ref:target.ref):null;
    const view=e('section',undefined,'preview-new-note');append(view,crumbs([['Research notebook','#notes'],['New note']]),e('h1',target?'Contribute a research note':'Draft a new research statement'),p('State your claim, give the reasoning, and make its scope and assumptions explicit.'));
    if(target)append(view,append(e('div',undefined,'preview-callout'),p('This note is about the '+(isArgument?'argument for:':'statement:' )),link(target.title,claimUrl(target)),p('Revision '+about.sha256.slice(0,16)+'…','preview-mono')));
    const form=e('form',undefined,'nb-form');
    function field(label,name,kind='textarea',placeholder='') {const l=e('label',undefined,'nb-field');l.append(e('span',label));const n=e(kind);n.name=name;n.id='draft-'+name;n.placeholder=placeholder;if(kind==='textarea')n.rows=4;if(['title','claim','reasoning'].includes(name))n.required=true;l.append(n);form.append(l);return n;}
    const title=field('Title','title','input','A concise description of the finding or open question');
    const relationLabel=e('label',undefined,'nb-field');relationLabel.append(e('span','How this note relates'));const relation=e('select');relation.name='relation';for(const [value,label]of[['challenges','Challenges or questions'],['supports','Supports'],['explains','Explains'],['reproduces','Reproduces']]){const o=e('option',label);o.value=value;relation.append(o);}relationLabel.append(relation);if(target)form.append(relationLabel);
    const claim=field('Your claim or question','claim','textarea','Which exact part might fail, or what new statement are you proposing?');
    const reasoningField=field('Reasoning and evidence','reasoning','textarea','Give the mathematical argument, observations or reproducible artifact links. Distinguish a test from a proof.');
    const scope=field('Scope and your own assumptions','scope','textarea','Which parameters, distributions and model? Which unproved statements does your reasoning use?');
    form.append(p('This prototype keeps drafts in memory in this tab. It does not publish a note, request review, or run an attached script.','nb-hint'));
    const submit=e('button','Save draft in this preview','button button-primary');submit.type='submit';form.append(append(e('div',undefined,'nb-form-actions'),link('Cancel',target?claimUrl(target):'#notes','button button-quiet'),submit));
    form.addEventListener('submit',event=>{event.preventDefault();const note={id:'local-'+(++draftCounter),title:title.value.trim(),relation:target?relation.value:'proposes',claim:claim.value.trim(),reasoning:reasoningField.value.trim(),scope:scope.value.trim(),about,aboutType:isArgument?'argument':'statement',statementId:target?.id,aboutTitle:target?.title,scheme:target?.where[0].scheme};if(!note.title||!note.claim||!note.reasoning)return;state.drafts.push(note);location.hash='#draft/'+note.id;});view.append(form);main.append(view);
  }
  function about() {
    const view=e('section',undefined,'preview-note-body');append(view,crumbs([['About this preview']]),head('Crucible','Evidence in the website','A local design proposal using the current Crucible shell and pinned repository results.'),e('h2','One research record, several entry points'),p('A scheme links to its security and correctness arguments. A graph point links to the argument behind that value. An assumption links back to every result that uses it. Research notes explain, support or challenge exact statement and argument revisions.'),e('h2','What is real here'),p('The parameter identities, resource measurements and research statements are drawn from the private research repository. The logo and base styling are copied from the current website checkout. Draft-note actions are local demonstrations; no backend or hosted website is changed.'),e('h2','Boundaries'),p('Supplied arguments are not independently accepted proofs. Selecting a conjecture is a display policy. Creating an objection is not an automatic refutation. Native estimator outputs need explicit model and KEM conversions before entering the common curve.'),link('Read the full authoring draft ↗','../../docs/ASSUMPTIONS-DRAFT.txt'));main.append(view);
  }
  function render(focusId) {
    observers.forEach(o=>o.disconnect());observers=[];main.replaceChildren();
    const parts=location.hash.slice(1).split('/'),route=parts[0]||'scheme',id=decodeURIComponent(parts[1]||'mlkem');
    document.querySelectorAll('[data-nav]').forEach(a=>{const selected=a.dataset.nav===(['notes','note','new','draft'].includes(route)?'notes':route==='about'?'about':'schemes');if(selected)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});
    if(route==='scheme')overview(scheme(id));
    else if(route==='schemes')catalogue();
    else if(route==='evidence')hub(scheme(id),parts[2]);
    else if(route==='claim'&&records[id])reader(records[id]);
    else if(route==='notes')notebook();
    else if(route==='note'&&data.notes.some(n=>n.id===id))noteReader(data.notes.find(n=>n.id===id));
    else if(route==='draft'&&state.drafts.some(n=>n.id===id))noteReader(state.drafts.find(n=>n.id===id),true);
    else if(route==='new')composer(id,parts[2]);
    else if(route==='about')about();
    else main.append(append(e('section'),head('Local preview','This view is not available','Return to the three worked scheme examples.'),link('All schemes','#schemes','button button-primary')));
    document.title=(main.querySelector('h1')?.textContent||'Evidence')+' · Crucible preview';
    document.getElementById('announce').textContent=main.querySelector('h1')?.textContent||'View updated';
    if(focusId)requestAnimationFrame(()=>document.getElementById(focusId)?.focus({preventScroll:true}));
  }
  window.addEventListener('hashchange',()=>{render();window.scrollTo({top:0,behavior:'instant'});});
  render();
})();
