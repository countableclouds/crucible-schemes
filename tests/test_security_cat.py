import copy
from decimal import Decimal
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c
from crucible_security import cat, evidence_dashboard, model


class CatEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved=c.read(c.ROOT/'research/runs/cat-v1/results.json')
        cls.projection=cat.project()

    def test_complete_run_and_explicit_noncoverage(self):
        x=self.projection
        self.assertEqual(x['summary'],{'constructions':14,'configurations':395,
          'cat_configurations_tested':55,'native_predictions':80,'toy_calibrations':4,
          'failed_calls':0,'common_kem_bounds_added':0,'correctness_claims_preserved':395})
        for row in x['compatibility']:
            self.assertEqual(row['executed_configurations'],row['configurations'] if row['scheme']=='classic-mceliece' else 0)
        self.assertTrue(all(not r['numeric_graph_eligible'] for r in x['correctness_claims']))

    def test_native_predictions_cannot_enter_proof_validator(self):
        for entry in self.projection['records']:
            r=entry['record']
            self.assertFalse(r['common_kem_graph_eligible'])
            self.assertEqual(r['evidence_kind'],'model-prediction')
            self.assertEqual(r['review_status'],'not-reviewed')
            self.assertEqual(r['model_sha256'],c.digest(cat.MODEL))
            self.assertNotEqual(r['model_sha256'],model.MODEL_SHA256)
            with self.assertRaises(ValueError):model.validate(r)

    def test_prediction_and_calibration_are_distinct_evidence(self):
        expected={'toy-isd0':(12325,65,1024),'toy-isd1':(112366,7,1024),
          'toy-isd2':(407800,0,1024),'toy-isd2-stronger':(953707,22,4096)}
        for r in self.projection['calibrations']:
            self.assertEqual((int(r['simulated_gates']),r['successes'],r['trials']),expected[r['id']])
            self.assertEqual(r['native']['cost_gates'],r['simulated_gates'])
        self.assertEqual(sum(r['trials'] for r in self.projection['calibrations']),7168)

    def test_finite_probability_points_not_cost_over_probability(self):
        curves=[r['record'] for r in self.projection['records'] if r['record']['requested_native_probability']]
        self.assertEqual(len(curves),15)
        for r in curves:
            self.assertTrue(r['requested_prediction_reached'])
            self.assertGreaterEqual(Decimal(r['native']['intervals']['prob']['lower']),Decimal(r['requested_native_probability']))
            self.assertGreater(Decimal(r['native']['intervals']['lgratio']['lower']),Decimal(r['native']['intervals']['lgcost']['upper']))
        seed=next(r['record'] for r in self.projection['records'] if r['record']['id']=='seed-isd2-75c7b10d4c674ac52bcb')
        self.assertEqual(seed['native']['intervals']['lgratio'],{'lower':'150.585263','upper':'150.585264'})

    def test_parameter_binding_refuses_other_families_and_changed_specs(self):
        for family in c.read(c.ROOT/'catalogue.json')['packages']:
            for release in c.family(family['id'])['constructions']:
                d=c.construction(family['id'],release['id']);cfg=d['configurations'][0]
                if family['id']=='classic-mceliece':
                    p=cat.problem_parameters(d,cfg)
                    self.assertGreater(p['N']-p['K'],p['W'])
                    if release['id']=='length-research-v1':self.assertEqual(p,{'N':840,'K':72,'W':64})
                    else:self.assertEqual(p,{'N':3488,'K':2720,'W':64})
                    changed=copy.deepcopy(d);changed['specification_sha256']='0'*64
                    with self.assertRaises(ValueError):cat.problem_parameters(changed,cfg)
                else:
                    with self.assertRaises(ValueError):cat.problem_parameters(d,cfg)

    def test_parser_rejects_missing_repeated_nonfinite_and_out_of_range_data(self):
        raw=self.saved['results'][0]['stdout']
        for bad in ['',raw.replace('prob [','prob [NaN,'),raw.replace('problem=uniformmatrix','problem=hqc'),
          raw.replace('cost ','cost -',1),raw.replace('prob [','prob2 [')]:
            with self.assertRaises(ValueError):cat.parse_prediction(bad)
        native=cat.parse_prediction(raw)
        lo=native['intervals']['prob']['lower'];hi=native['intervals']['prob']['upper']
        with self.assertRaises(ValueError):cat.parse_prediction(raw.replace('prob ['+lo+','+hi+']','prob [1.1,1.2]'))

    def test_rejects_incomplete_run_wrong_target_and_changed_producer(self):
        original=c.read
        for mutation in ['missing','target','producer','output']:
            run=copy.deepcopy(self.saved)
            if mutation=='missing':run['results'].pop()
            elif mutation=='target':run['results'][0]['argv'][1]='999'
            elif mutation=='producer':run['build']['bridge_sha256']='0'*64
            else:run['results'][0]['stdout']=run['results'][0]['stdout'].replace('N=840','N=848')
            def read(path,*args,**kwargs):
                if Path(path)==c.ROOT/'research/runs/cat-v1/results.json':return run
                return original(path,*args,**kwargs)
            with patch.object(c,'read',side_effect=read),self.assertRaises(ValueError):cat.project()

    def test_projection_determinism_and_safe_html_data(self):
        manifest=c.read(c.ROOT/'research/runs/cat-v1/manifest.json')
        for pin in manifest['files']:
            self.assertEqual(hashlib.sha256(c.local_file(c.ROOT,pin['path']).read_bytes()).hexdigest(),pin['sha256'],pin['path'])
        with tempfile.TemporaryDirectory() as directory:
            cat.build_report(directory)
            for name in ['evidence.json','dashboard.html','manifest.json']:
                self.assertEqual(Path(directory,name).read_bytes(),(c.ROOT/'reports/security/evidence'/name).read_bytes())
        value=copy.deepcopy(self.projection);value['model']['problem']='</script><img src=x onerror=alert(1)>'
        html=evidence_dashboard.render(value)
        self.assertNotIn('<img src=x',html)
        self.assertIn('\\u003c/script\\u003e',html)


if __name__=='__main__':unittest.main()
