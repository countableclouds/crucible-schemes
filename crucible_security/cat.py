"""Qualified CAT evidence. Deliberately separate from proof-bound selection."""
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

from crucible_schemes import catalogue as c
from . import family_bounds, model

ARCHIVE_SHA256 = '691e21b9829bd49e715016b4a4e7988a56d4c5ebd46eb252029f5b9e754df812'
VERSION = '20231020'
MODEL = {
    'id':'cat-20231020-uniformmatrix-native-v1', 'adversary':'classical',
    'problem':'Recover the sampled weight-W error from a uniform binary systematic matrix and its syndrome.',
    'cost':'CAT native Boolean circuit gates: unary/binary gates 1, mux 3, conditional swap 4; fixed wiring free.',
    'success':'Native prob and collision-adjusted prob2 predictions; neither is a KEM game-win guarantee.',
    'preprocessing':'Circuit generation and its precomputation excluded; circuit evaluation counted.',
    'memory':'RAM operations implemented as circuits; no separate peak-storage or physical-communication estimate.',
    'intervals':'MPFI outward rounding of a model prediction; not a confidence interval or a proof of model accuracy.',
    'normalization':'lgcost is log2 finite circuit cost; lgratio is log2(cost/prob), an efficiency ratio, not a fixed-success budget.',
    'kem_wrapper':'Excluded: exact KDF, key comparison, applicability proof and any preprocessing conversion.'}
PARAM_NAMES = {
 'isd0':'I RE X YX P L Z QU QF FW'.split(),
 'isd1':'I RE X YX PI L Z QU QF WI FW'.split(),
 'isd2':'I RE X YX PIJ PI L0 L1 CP CS D Z QU0 QF0 WI0 QU1 QF1 WI1 FW'.split()}
INTERVAL_NAMES = ['lgratio','lgratio2','lgcost','prob','lgprob','prob2','lgprob2']
NUMBER = r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?'
INTERVAL = re.compile(r'('+ '|'.join(INTERVAL_NAMES)+r') \[('+NUMBER+r'),('+NUMBER+r')\]')


def parse_prediction(raw):
    if not isinstance(raw,str) or not raw.strip() or len(raw)>20000: raise ValueError('CAT output length')
    line=raw.splitlines()[0]
    m=re.fullmatch(r'predictedcp problem=uniformmatrix N=([0-9]+),K=([0-9]+),W=([0-9]+) attack=(isd[012]) ([A-Z0-9=,]+) (.+)',line)
    if not m: raise ValueError('Malformed CAT prediction')
    n,k,w=map(int,m.group(1,2,3));attack=m[4]
    if not 4<=n<=16384 or not 2<=k<n or not 1<=w<n-k: raise ValueError('CAT problem domain')
    pairs=[x.split('=') for x in m[5].split(',')]
    if [p[0] for p in pairs] != PARAM_NAMES[attack] or any(len(p)!=2 or not p[1].isdigit() or len(p[1])>200 for p in pairs):
        raise ValueError('CAT parameter names/order')
    params={key:int(value) for key,value in pairs}
    if params['I']<1 or params['RE']<1 or params['I']%params['RE']: raise ValueError('CAT iteration/reset domain')
    tail=m[6]; intervals={}
    for match in INTERVAL.finditer(tail):
        name,lo,hi=match.groups()
        if name in intervals or any(len(v)>100 for v in (lo,hi)): raise ValueError('Repeated/oversized interval')
        a,b=Decimal(lo),Decimal(hi)
        if not a.is_finite() or not b.is_finite() or a>b or any(abs(v.adjusted())>10000 for v in (a,b)):
            raise ValueError('Invalid CAT interval')
        if name in ('prob','prob2') and not 0<a<=b<=1: raise ValueError('Invalid probability')
        intervals[name]={'lower':lo,'upper':hi}
    remainder=INTERVAL.sub('',tail).strip()
    costmatch=re.fullmatch(r'cost ([1-9][0-9]{0,1999})',remainder)
    if not costmatch or set(intervals)!=set(INTERVAL_NAMES): raise ValueError('Unexpected CAT fields')
    return {'problem':{'N':n,'K':k,'W':w},'attack':attack,'attack_parameters':params,
            'cost_gates':costmatch[1],'intervals':intervals}


def target(definition,config,root=c.ROOT):
    return {'scheme':definition['scheme'],'release':definition['release'],
        'configuration':config['id'],'parameters':config['parameters'],
        'specification_sha256':definition['specification_sha256'],
        'protocol_sha256':model.protocol_identity(definition,config,root)}


def problem_parameters(definition,config):
    identity=definition['scheme'],definition['release']
    if identity not in {('classic-mceliece','length-research-v1'),('classic-mceliece','20221023-oqs016-v1')}:
        raise ValueError('No CAT applicability binding for this construction')
    if definition['specification_sha256'] != family_bounds.PINNED[identity]:
        raise ValueError('CAT binding has not been reviewed for changed specification')
    if c.select(definition,parameters=config['parameters'])['id'] != config['id']:
        raise ValueError('Configuration identity mismatch')
    p=config['parameters']
    n,m,t=(p['n'],p['m'],p['t']) if identity[1]=='length-research-v1' else family_bounds.MCELIECE_PARAMETERS[p['parameter_set']]
    k=n-m*t
    if identity[1]=='length-research-v1' and p['code_dimension'] != k: raise ValueError('Code dimension mismatch')
    if config['sizes']['ciphertext'] != (m*t+7)//8 or config['sizes']['public_key'] != m*t*((k+7)//8):
        raise ValueError('Unexpected syndrome or matrix encoding')
    return {'N':n,'K':k,'W':t}


def compatibility(root=c.ROOT):
    rows=[]
    reasons={
      'teaching-dh-kem':('new-attack-required','CAT has no finite-field discrete-log circuit. Existing Crucible proofs remain separate.'),
      'rsa-kem':('new-attack-required','CAT has no factoring circuit. Practical NFS estimates need their own cost/success model.'),
      'dhkem-x25519':('new-attack-required','CAT has no elliptic-curve discrete-log circuit. Field/group arithmetic and full KEM binding are needed.'),
      'ml-kem':('different-backend','Use a pinned lattice-estimator adapter; account for exact noise, module structure, compression, and full KEM separately.'),
      'frodokem':('different-backend','Use a pinned LWE lattice-estimator adapter with exact discrete noise; parameter names alone are insufficient.'),
      'sntrup':('different-backend','Use a scheme-specific NTRU estimator binding; do not substitute a circulant NTRU preset for x^p-x-1.'),
      'hqc':('new-applicability-model','Generic decoding circuits are relevant, but CAT uniformmatrix is not an HQC key/ciphertext distribution or complete attack.')}
    for fam in c.read(root/'catalogue.json')['packages']:
      for rel in c.family(fam['id'],root)['constructions']:
        d=c.construction(fam['id'],rel['id'],root)
        mapped=0
        for cfg in d['configurations']:
          try: problem_parameters(d,cfg);mapped+=1
          except ValueError: pass
        if mapped:
          status='conditional-problem-mapping'
          reason='Native decoding predictor accepts these dimensions. Transfer from uniform matrices to the exact Goppa key distribution is an unproved applicability premise; this is not a full KEM estimate.'
        else: status,reason=reasons.get(d['scheme'],('not-assessed','No registered applicability adapter.'))
        rows.append({'scheme':d['scheme'],'release':d['release'],'configurations':len(d['configurations']),
          'mapped_configurations':mapped,'status':status,'reason':reason})
    return rows


def plan(source,root=c.ROOT):
    """Bounded experiment plan. Published precomputed outputs are seeds, not results."""
    cases=[];published=[]
    for rel in c.family('classic-mceliece',root)['constructions']:
      d=c.construction('classic-mceliece',rel['id'],root)
      for cfg in d['configurations']:
        pp=problem_parameters(d,cfg);t=target(d,cfg,root)
        case={'id':'baseline-'+cfg['id'][:20],'target':t,'problem':pp,'attack':'isd0',
          'Q':[1,1,1,1,0,0,0,1,1,1],'mode':'predict','origin':'Fixed baseline; not an optimized attack.'}
        cases.append(case)
        if rel['id']=='20221023-oqs016-v1':published.append((t,pp))
    for attack,filename in [('isd1','isdpredict1.out.precomputed'),('isd2','isdpredict2.out.precomputed')]:
      best={}
      for line in (source/filename).read_text().splitlines():
        m=re.search(r'searchparams problem=uniformmatrix N=([0-9]+),K=([0-9]+),W=([0-9]+) attack='+attack+r' ([A-Z0-9=,]+) lgratio \[('+NUMBER+r'),('+NUMBER+r')\]',line)
        if not m: continue
        key=tuple(map(int,m.group(1,2,3)))
        pairs=[item.split('=') for item in m[4].split(',')]
        if [x[0] for x in pairs]!=PARAM_NAMES[attack]: raise ValueError('Unexpected bundled seed format')
        p={'attack_parameters':{a:int(b) for a,b in pairs},'score':Decimal(m[6])}
        if key not in best or p['score']<best[key][0]['score']: best[key]=(p,line)
      for t,pp in published:
        p,line=best[tuple(pp.values())]
        cases.append({'id':'seed-'+attack+'-'+t['configuration'][:20],'target':t,'problem':pp,'attack':attack,
          'Q':[p['attack_parameters'][k] for k in PARAM_NAMES[attack]],'mode':'predict',
          'origin':{'archive_file':filename,'line_sha256':hashlib.sha256(line.encode()).hexdigest(),'selection':'Lowest upper lgratio in this bundled file for this exact problem and attack; not a global optimum.'},
          'curve_targets':['0.25','0.5001','0.75'] if attack=='isd2' else []})
    for attack,w,q in [('isd0',2,[1,1,1,1,0,0,0,1,1,0]),('isd1',2,[1,1,1,1,1,2,0,4,1,1,0]),('isd2',4,[1,1,1,1,1,2,1,1,1,1,1,0,4,1,1,4,1,1,0])]:
      cases.append({'id':'toy-'+attack,'target':None,'problem':{'N':48,'K':36,'W':w},'attack':attack,'Q':q,
        'mode':'calibrate','trials':1024,'origin':'Synthetic uniform-matrix calibration, not a KEM attack experiment.'})
    return {'format':'crucible-cat-plan-v1','version':VERSION,'archive_sha256':ARCHIVE_SHA256,
            'timeout_seconds_per_call':90,'cases':cases}


ASSUMPTIONS = [
 {'id':'cat-probability-model','kind':'predictor-premise','status':'not-proved',
  'statement':'CAT transition, collision, queue and reset models adequately predict this attack under its stated random-instance experiment.',
  'role':'success prediction','scope':'Exact CAT version, problem and attack parameters; toy checks do not prove transfer to large instances.'},
 {'id':'cat-goppa-transfer','kind':'distribution-transfer','status':'not-proved',
  'statement':'The uniform-matrix prediction remains applicable to the exact conditioned Goppa public-key and honest-error distribution.',
  'role':'target applicability','scope':'Pinned McEliece releases and exact configurations; low-rate shortened codes need their own scrutiny.'},
 {'id':'cat-cost-formula','kind':'implementation-model-obligation','status':'small-instance-checks-only',
  'statement':'The native cost formula agrees with the native meta-circuit at these attack parameters.',
  'role':'cost prediction','scope':'Four toy circuit counts checked here. No all-parameter proof or full-size circuit simulation is supplied.'},
 {'id':'cat-kem-completion','kind':'open-proof-obligation','status':'not-supplied',
  'statement':'Bind decoding recovery to the complete KEM experiment, count its KDF/equality, translate the gate basis and reconcile preprocessing.',
  'role':'eligibility for the common KEM graph','scope':'Native predictions cannot enter the existing 75%-win RAM-gate proof envelope.'}]


def project_run(run_name,root=c.ROOT):
    """Revalidate saved outputs without running CAT or importing external code."""
    folder=root/'research/runs'/c.slug(run_name)
    p=c.read(folder/'plan.json');run=c.read(folder/'results.json')
    pins=[model.file_pin(path,root) for path in [f'research/runs/{run_name}/plan.json',f'research/runs/{run_name}/results.json',
          'integrations/cryptattacktester/bridge.cpp','integrations/cryptattacktester/build.py','integrations/cryptattacktester/run.py','crucible_security/cat.py']]
    if p['format']!='crucible-cat-plan-v1' or p['version']!=VERSION or p['archive_sha256']!=ARCHIVE_SHA256:
        raise ValueError('Unknown CAT plan version')
    if run['format']!='crucible-cat-run-v1' or run['plan_sha256']!=pins[0]['sha256']:
        raise ValueError('CAT plan identity mismatch')
    build=run['build']
    if build['version']!=VERSION or build['archive_sha256']!=ARCHIVE_SHA256 or build['bridge_sha256']!=pins[2]['sha256'] or build['builder_sha256']!=pins[3]['sha256'] or run['runner_sha256']!=pins[4]['sha256']:
        raise ValueError('Changed CAT producer or archive')
    cases={x['id']:x for x in p['cases']}
    if len(cases)!=len(p['cases']) or len(cases)>200:raise ValueError('CAT case inventory')
    expected={}
    for case in cases.values():
        if case['target']:
            t=case['target'];d=c.construction(t['scheme'],t['release'],root);cfg=c.select(d,configuration=t['configuration'])
            if t!=target(d,cfg,root) or case['problem']!=problem_parameters(d,cfg):raise ValueError('CAT target binding mismatch')
        expected[case['id']]=(case,None)
        for probability in case.get('curve_targets',[]): expected[case['id']+'-p'+probability]=(case,probability)
    if len(run['results'])!=len(expected) or set(x['id'] for x in run['results'])!=set(expected):raise ValueError('Incomplete/duplicate CAT run')
    records=[];calibrations=[];failures=[]
    for item in run['results']:
        case,requested=expected[item['id']];q=item['Q']
        if item['case_id']!=case['id'] or item['requested_recovery_probability']!=requested or len(q)!=len(case['Q']) or any(type(v) is not int or not 0<=v<2**665 for v in q):raise ValueError('CAT run parameters')
        if (requested is None and q!=case['Q']) or q[1:]!=case['Q'][1:] or q[0]<case['Q'][0]:raise ValueError('CAT changed attack parameters')
        argv=[case['mode'],*[str(case['problem'][k]) for k in ('N','K','W')],case['attack'],','.join(map(str,q))]
        if case['mode']=='calibrate':argv.append(str(case['trials']))
        if item['argv']!=argv:raise ValueError('CAT command mismatch')
        if item['status'] in ('error','timeout'):
            failures.append({'id':item['id'],'status':item['status'],'stderr':item['stderr']});continue
        if item['status']!='ok' or item['returncode']!=0:raise ValueError('Unknown CAT result status')
        native=parse_prediction(item['stdout'])
        if native['problem']!=case['problem'] or native['attack']!=case['attack'] or list(native['attack_parameters'].values())!=q:raise ValueError('CAT output does not match request')
        expected_lines=2 if case['mode']=='calibrate' else 1
        if len(item['stdout'].splitlines())!=expected_lines:raise ValueError('Unexpected CAT output lines')
        if case['mode']=='calibrate':
            m=re.fullmatch(r'calibration trials=([0-9]+) successes=([0-9]+) gates=([0-9]+) problem_seeds=0\.\.([0-9]+) attack_seed=default',item['stdout'].splitlines()[1])
            if not m:raise ValueError('Invalid calibration receipt')
            trials,successes,gates,last=map(int,m.groups())
            if trials!=case['trials'] or not 0<=successes<=trials or gates!=int(native['cost_gates']) or last!=trials-1:raise ValueError('Calibration count mismatch')
            calibrations.append({'id':item['id'],'native':native,'trials':trials,'successes':successes,'simulated_gates':str(gates),
              'sampling':'Deterministic synthetic problem seeds 0..'+str(last)+'; fixed default attack seed; descriptive reproducibility check, not an independent statistical guarantee.'})
            continue
        achieved=requested is None or Decimal(native['intervals']['prob']['lower'])>=Decimal(requested)
        record={'format':'crucible-qualified-attack-evidence-v1','id':item['id'],'target':case['target'],
          'provider':{'name':'CryptAttackTester','version':VERSION,'archive_sha256':ARCHIVE_SHA256},
          'evidence_kind':'model-prediction','review_status':'not-reviewed','model_sha256':c.digest(MODEL),
          'native':native,'requested_native_probability':requested,'requested_prediction_reached':achieved,
          'requested_probability_basis':'prob, before collision correction; the raw runner scheduling field calls this requested_recovery_probability. It is not a guaranteed KEM or uniform-matrix recovery probability.',
          'common_kem_graph_eligible':False,'ineligibility':'Native decoding experiment and cost model; unproved applicability and incomplete KEM conversion.',
          'dependencies':[x['id'] for x in ASSUMPTIONS], 'origin':case['origin'],
          'raw_output_sha256':hashlib.sha256(item['stdout'].encode()).hexdigest(),'artifact_pins':pins}
        records.append({'record':record,'record_sha256':c.digest(record)})
    covered={r['record']['target']['configuration'] for r in records}
    rows=compatibility(root)
    for row in rows:
        row['executed_configurations']=len({r['record']['target']['configuration'] for r in records if (r['record']['target']['scheme'],r['record']['target']['release'])==(row['scheme'],row['release'])})
    correctness=[]
    for row in rows:
        d=c.construction(row['scheme'],row['release'],root)
        for cfg in d['configurations']:
            correctness.append({'target':target(d,cfg,root),'label':cfg.get('alias',cfg['id']),
                'source_claim':cfg.get('correctness'), 'projection_status':'imported-without-new-verification',
                'numeric_graph_eligible':False,'reason':'Structured probability experiment, quantifiers, bound, conditions and proof pins must be reviewed before numeric normalization.'})
    return {'format':'crucible-qualified-evidence-projection-v1','model':MODEL,'model_sha256':c.digest(MODEL),
      'records':records,'calibrations':calibrations,'failures':failures,'compatibility':rows,'assumptions':ASSUMPTIONS,
      'correctness_claims':correctness,'provenance':{'build':build,'pins':pins},
      'summary':{'constructions':len(rows),'configurations':sum(r['configurations'] for r in rows),
        'cat_configurations_tested':len(covered),'native_predictions':len(records),'toy_calibrations':len(calibrations),
        'failed_calls':len(failures),'common_kem_bounds_added':0,'correctness_claims_preserved':len(correctness)}}


def project(root=c.ROOT):
    main=project_run('cat-v1',root)
    extra=project_run('cat-calibration-v1',root)
    if extra['records']:raise ValueError('The follow-up run must contain only calibration cases')
    main['calibrations'].extend(extra['calibrations']);main['failures'].extend(extra['failures'])
    main['provenance']['follow_up']=extra['provenance']
    main['summary']['toy_calibrations']=len(main['calibrations'])
    main['summary']['failed_calls']=len(main['failures'])
    return main


def build_report(output,root=c.ROOT):
    from .evidence_dashboard import render
    value=project(root);output=Path(output);output.mkdir(parents=True,exist_ok=True)
    (output/'evidence.json').write_text(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n')
    (output/'dashboard.html').write_text(render(value))
    manifest={'format':'crucible-evidence-report-files-v1','files':[
      {'path':name,'sha256':hashlib.sha256((output/name).read_bytes()).hexdigest()} for name in ('evidence.json','dashboard.html')]}
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    return value['summary']
