import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from crucible_schemes import catalogue as c
from crucible_schemes.scaffold import create
from crucible_security import proposals, model, report


class ProposalDossierTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        create('future-kem','Future KEM',self.root)

    def test_unknown_future_family_can_package_without_fabricated_metrics(self):
        value=proposals.dossier('future-kem',root=self.root)
        self.assertEqual(value['configurations'],[])
        self.assertEqual(value['security_records'],[])
        self.assertIsNone(value['implementation'])
        self.assertIsNone(value['website_specification'])
        self.assertEqual(proposals.validate_dossier(value,self.root)['configurations'],0)

    def test_unlisted_admissible_configuration_can_carry_a_bound_record(self):
        path=self.root/'schemes/future-kem/constructions/draft-1/definition.json'
        definition=c.read(path);definition['size_formulas']['shared_secret']=32
        path.write_text(json.dumps(definition))
        config=c.select(definition,parameters={'n':17})
        (self.root/'fixture.txt').write_text('Synthetic schema fixture; no mathematical theorem is claimed.')
        pin=model.file_pin('fixture.txt',self.root)
        record={'format':model.FORMAT,'id':'future-fixture','label':'Synthetic pending fixture','target':{
            'scheme':'future-kem','release':'draft-1','configuration':config['id'],'parameters':{'n':17},
            'specification_sha256':definition['specification_sha256'],
            'protocol_sha256':model.protocol_identity(definition,config,self.root)},
            'comparison_model_sha256':model.MODEL_SHA256,'evidence_kind':'proof-supplied',
            'statement':'Synthetic pending statement for a new family, not a proven bound.',
            'success':{'kind':'IND-CCA-game-win-probability','probability_lower_bound':{'numerator':'3','denominator':'4'}},
            'cost':{'kind':'finite-cutoff-upper-bound','constants':{},'preprocessing_gates':'0','online_gates':'100',
                    'preprocessing_read_bits':'0','preprocessing_write_bits':'16','online_read_bits':'8','online_write_bits':'0',
                    'live_bits_upper_bound':'256','depth_upper_bound':'124','decapsulation_queries':'0'},
            'derivation':None,
            'proof':pin,'artifacts':[pin],'dependencies':[{'id':'fixture','status':'unproved','statement':'Test data, not an actual mathematical proof.'}]}
        self.assertTrue(model.validate(record,self.root)['meets_success_target'])
        self.assertEqual(model.validate(record,self.root)['total_gates_upper_bound'],'124')
        folder=self.root/'security/claims';folder.mkdir(parents=True)
        (folder/'fixture.json').write_text(json.dumps(record))
        (self.root/'security/reviews.json').write_text(json.dumps({'format':'crucible-attack-reviews-v1','reviews':[]}))
        (self.root/'security/coverage.json').write_text(json.dumps({'format':'crucible-security-coverage-v1','assessments':[]}))
        projection=report.project(self.root)
        self.assertEqual(len(projection['records']),1)
        row=projection['series'][0]['configurations'][0]
        self.assertIsNone(row['stage']);self.assertIsNone(row['supplied_bound'])
        package=proposals.dossier('future-kem',root=self.root)
        self.assertEqual(package['configurations'][0]['id'],config['id'])
        self.assertEqual(package['security_records'],[record])
        self.assertEqual(proposals.validate_dossier(package,self.root)['configurations'],1)

    def test_changed_route_and_unknown_fields_invalidate_dossier(self):
        value=proposals.dossier('future-kem',root=self.root)
        altered=copy.deepcopy(value);altered['approved']=True
        with self.assertRaises(ValueError):proposals.validate_dossier(altered,self.root)
        route=self.root/'schemes/future-kem/constructions/draft-1/stages.json'
        content=c.read(route);content['description']='Updated plan';route.write_text(json.dumps(content))
        with self.assertRaises(ValueError):proposals.validate_dossier(value,self.root)

    def test_export_uses_actual_committed_inventory_and_keeps_author_claims(self):
        spec={'format':'crucible-kem-spec-v1','version':'draft-1','name':'Future KEM',
              'security':{'claim':'No security bound is known.'},'references':[],'implementation':None}
        (self.root/'proposal.json').write_text(json.dumps(spec))
        value=proposals.dossier('future-kem',specification='proposal.json',root=self.root)
        (self.root/'dossier.json').write_text(json.dumps(value))
        def git(*args):return subprocess.check_output(['git',*args],cwd=self.root,stderr=subprocess.DEVNULL).decode().strip()
        git('init');git('add','.')
        git('-c','user.name=Test Fixture','-c','user.email=fixture@example.invalid','commit','-m','Synthetic proposal fixture')
        commit=git('rev-parse','HEAD')
        exported=proposals.export_website('dossier.json','example/research',commit,root=self.root)
        self.assertEqual(exported['security'],spec['security'])
        self.assertIsNone(exported['implementation'])
        self.assertIn('/blob/'+commit+'/dossier.json',exported['references'][-1]['url'])
        self.assertEqual(len(exported['references']),1)
        for bad in ('main','0'*39,'$(pwd)'):
            with self.assertRaises(ValueError):proposals.export_website('dossier.json','example/research',bad,root=self.root)
        with self.assertRaises(ValueError):proposals.export_website('dossier.json','example/research','0'*40,root=self.root)
        # Editing even a non-protocol plan requires a fresh dossier and commit.
        (self.root/'proposal.json').write_text(json.dumps({**spec,'name':'Changed'}))
        with self.assertRaises(ValueError):proposals.export_website('dossier.json','example/research',commit,root=self.root)

    def test_missing_author_spec_and_wrong_release_are_explicit(self):
        value=proposals.dossier('future-kem',root=self.root)
        (self.root/'dossier.json').write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError,'authored'):
            proposals.export_website('dossier.json','example/research','0'*40,root=self.root)
        (self.root/'wrong.json').write_text(json.dumps({'format':'crucible-kem-spec-v1','version':'another-release'}))
        with self.assertRaisesRegex(ValueError,'exact construction'):
            proposals.dossier('future-kem',specification='wrong.json',root=self.root)

    def test_existing_native_package_dossier_keeps_identity_separate(self):
        value=proposals.dossier('dhkem-x25519','1')
        self.assertEqual(value['implementation']['id'],'reference-v1')
        self.assertEqual(len(value['configurations']),1)
        self.assertEqual(len(value['security_records']),1)
        self.assertTrue(value['security_records'][0]['id'].startswith('ram-x25519-bsgs-v1-'))
        self.assertEqual(proposals.validate_dossier(value)['configurations'],1)


if __name__=='__main__':unittest.main()
