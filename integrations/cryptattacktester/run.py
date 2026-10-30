#!/usr/bin/env python3
"""Execute a bounded predeclared CAT experiment plan inside a disposable worker.

No arbitrary executable names/flags in the plan. Complete native stdout retained.
Curve iteration guesses are only scheduling hints: CAT re-evaluates each point.
"""
import argparse
from decimal import Decimal, localcontext, ROUND_CEILING
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time


def run(plan_path,build,output):
    plan=json.loads(plan_path.read_text())
    receipt=json.loads((build/'build.json').read_text())
    if plan['archive_sha256']!=receipt['archive_sha256']: raise ValueError('Wrong CAT build')
    binary=build/('cryptattacktester-'+plan['version'])/'crucible_bridge'
    if hashlib.sha256(binary.read_bytes()).hexdigest()!=receipt['binaries']['crucible_bridge']: raise ValueError('Changed bridge binary')
    results=[]
    result={'format':'crucible-cat-run-v1','plan_sha256':hashlib.sha256(plan_path.read_bytes()).hexdigest(),
      'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'build':receipt,'results':results}
    def save(): output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    def call(case,q,label,target_probability=None):
      pp=case['problem']
      if case['mode'] not in ('predict','calibrate') or case['attack'] not in ('isd0','isd1','isd2'): raise ValueError('Unknown CAT operation')
      args=[case['mode'],*[str(pp[k]) for k in ('N','K','W')],case['attack'],','.join(map(str,q))]
      if case['mode']=='calibrate': args.append(str(case['trials']))
      entry={'id':label,'case_id':case['id'],'Q':q,'requested_recovery_probability':target_probability,'argv':args}
      start=time.monotonic()
      try:
        completed=subprocess.run([str(binary),*args],text=True,capture_output=True,timeout=min(plan['timeout_seconds_per_call'],90))
        entry.update(status='ok' if completed.returncode==0 else 'error',returncode=completed.returncode,stdout=completed.stdout,stderr=completed.stderr)
      except subprocess.TimeoutExpired:
        entry.update(status='timeout',stdout='',stderr='Per-call 90-second cap reached.')
      entry['elapsed_seconds']=round(time.monotonic()-start,3)
      results.append(entry);save();print(label,entry['status'],flush=True)
      return entry
    for case in plan['cases']:
      seed=call(case,case['Q'],case['id'])
      if seed['status']!='ok':continue
      for target in case.get('curve_targets',[]):
        m=re.search(r' prob \[([^,]+),([^\]]+)\]',seed['stdout'])
        with localcontext() as ctx:
          ctx.prec=240
          # Only a hint under the native reset-independence prediction. In
          # particular this is not a claimed generic success-amplification proof.
          p=Decimal(m[1]);t=Decimal(target)
          q=list(case['Q']);reset=q[1]
          blocks=((1-t).ln()/(1-p).ln()*Decimal(q[0])/reset*Decimal('1.00001')).to_integral_value(rounding=ROUND_CEILING)
          q[0]=max(q[0],int(blocks)*reset)
        if q[0].bit_length()>600: raise ValueError('Iteration scheduling cap')
        call(case,q,case['id']+'-p'+target,target)
    save()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();run(a.plan,a.build,a.output)
