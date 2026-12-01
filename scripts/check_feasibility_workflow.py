"""Real local Linux integration controls using explicitly INSECURE KEM fixtures.

Tests that resource success is not scientific approval, incorrect exchanges and
encodings cannot pass, oversized tuples do not execute, and altered evidence
cannot be replayed as a successful run. No public or production writes.
"""
from contextlib import ExitStack
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
from test_workflow import FIXTURE
from crucible_schemes import catalogue as c, implementations as impl, feasibility
from crucible_schemes.scaffold import create


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    results=[]
    scenarios=(
        ('insecure-but-feasible',FIXTURE,2,'observed-pass'),
        ('wrong-key-length',FIXTURE.replace('sk->length=1','sk->length=0'),2,'not-passed'),
        ('disagreeing-secret',FIXTURE.replace('ss->data[0]=3;ss->length=1','ss->data[0]=4;ss->length=1'),2,'not-passed'),
        ('oversized-ciphertext',FIXTURE,65537,'outside-byte-envelope'),
    )
    for label,source,n,expected in scenarios:
        root=(args.output/label).resolve();root.mkdir()
        create('insecure-fixture','INSECURE byte-copy feasibility control',root)
        folder=root/'schemes/insecure-fixture/constructions/draft-1'
        d=c.read(folder/'definition.json')
        d.update(setup={'kind':'none','delivery_bytes':0,'description':'No setup in this insecure fixture'},private_key_representation='One test byte, no security',
                 size_formulas={'public_key':{'param':'n'},'private_key':1,'ciphertext':{'param':'n'},'shared_secret':1})
        # This deliberately broad fixture domain is not a cryptographic claim.
        d['parameter_domain']['fields']['n']['maximum']=1048576
        row=c.select(d,parameters={'n':n})
        d['configurations']=[row]
        (folder/'definition.json').write_text(json.dumps(d))
        (root/'adapter.c').write_text(source)
        impl.register(d,'fixture-v1',{'kind':'native','status':'native-adapter','adapter':'adapter.c',
            'label':'INSECURE control','dependency':'Self-contained fixture'},root=root)
        original=c.construction
        with ExitStack() as patches:
            patches.enter_context(patch.object(c,'ROOT',root))
            patches.enter_context(patch.object(c,'construction',side_effect=lambda s,r=None:original(s,r,root=root)))
            record=feasibility.evaluate(d,row,root/'run',trials=1)
        assert record['status']==expected,(label,record['status'])
        audit=feasibility.audit(root/'run/feasibility.json')
        assert audit['status']==('consistent-observed-pass' if expected=='observed-pass' else 'not-passed')
        if label=='oversized-ciphertext':
            assert not (root/'run/build').exists()
        tamper_checks=0
        if expected=='observed-pass':
            path=root/'run/feasibility.json';original_bytes=path.read_bytes()
            for change in ('drop-attempt','weaken-cap','short-key','wrong-executable','other-configuration'):
                saved=json.loads(original_bytes)
                if change=='drop-attempt':saved['attempts'].pop()
                elif change=='weaken-cap':saved['attempts'][0]['measurement']['limits']['memory_bytes']*=2
                elif change=='short-key':saved['attempts'][0]['event']['lengths']['private_key']=0
                elif change=='wrong-executable':saved['attempts'][0]['measurement']['executable_sha256']='0'*64
                else:saved['configuration']=c.select(d,parameters={'n':3})
                saved['sha256']=c.digest({k:v for k,v in saved.items() if k!='sha256'})
                path.write_text(json.dumps(saved))
                try:feasibility.audit(path)
                except ValueError:tamper_checks+=1
                else:raise AssertionError('Altered evidence passed: '+change)
                finally:path.write_bytes(original_bytes)
        results.append({'case':label,'status':record['status'],'audit':audit,'tamper_cases_rejected':tamper_checks})
        (args.output/'summary.json').write_text(json.dumps({'results':results},indent=2)+'\n')
        print(label+': '+record['status'],flush=True)


if __name__=='__main__':main()
