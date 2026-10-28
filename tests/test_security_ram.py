import copy
import unittest

from crucible_schemes import catalogue as c
from crucible_security import bounds, circuits as g, model, proposals, ram, report


class RamGateTests(unittest.TestCase):
    def test_bit_access_price_does_not_depend_on_capacity(self):
        for capacity in (16,1<<200):
            machine=ram.Machine(capacity)
            address=g.bits(capacity-1,machine.address_width)
            self.assertEqual(machine.read_bit(address),0)
            machine.write_bit(address,1)
            self.assertEqual(machine.read_bit(address),1)
            self.assertEqual((machine.count,machine.read_bits,machine.write_bits,machine.total),(0,2,1,3))

    def test_word_transfers_and_address_arithmetic_are_not_single_operations(self):
        machine=ram.Machine(256)
        for offset in range(64): machine.write_bit(g.bits(offset,8),offset%2)
        values=[machine.read_bit(g.bits(offset,8)) for offset in range(64)]
        self.assertEqual(values,[offset%2 for offset in range(64)])
        self.assertEqual(machine.total,128)
        address,_=g.add(machine,g.bits(63,8),g.bits(1,8))
        self.assertEqual(g.integer(address),64)
        self.assertEqual(machine.total,128+5*8)
        self.assertTrue(machine.branch(1));self.assertEqual(machine.total,169)
        with self.assertRaises(ValueError):machine.read_bit([0])
        with self.assertRaises(ValueError):ram.Machine(3).read_bit([1,1])

    def test_circuit_recipe_runs_with_zero_addressed_transfers(self):
        machine=ram.Machine(1)
        self.assertEqual(g.integer(g.mul_mod(machine,g.bits(5,4),g.bits(7,4),g.bits(11,4))),2)
        self.assertEqual(machine.total,g.mul_mod_gates(4))
        self.assertEqual((machine.read_bits,machine.write_bits),(0,0))


class RamBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        definition=c.construction('teaching-dh-kem','7')
        cls.source=bounds.instantiate(definition,definition['configurations'][0])[1]
        cls.converted=ram.from_circuit(cls.source)

    def test_original_model_identity_is_preserved_and_threshold_unchanged(self):
        self.assertEqual(model.CIRCUIT_MODEL_SHA256,'14311bc9a9e22504bbfc6db3a7c54a2be62a3e436ea5fa35f5117165fc9c31af')
        self.assertNotEqual(model.MODEL_SHA256,model.CIRCUIT_MODEL_SHA256)
        self.assertEqual(model.MODEL['win_probability_target'],{'numerator':'3','denominator':'4'})

    def test_conversion_is_explicit_and_models_cannot_be_mixed(self):
        before,after=model.validate(self.source),model.validate(self.converted)
        self.assertEqual(before['total_gates_upper_bound'],after['total_gates_upper_bound'])
        self.assertEqual(after['memory_read_bits_upper_bound'],'0')
        self.assertEqual(after['memory_write_bits_upper_bound'],'0')
        self.assertEqual(self.converted['derivation']['source_record_sha256'],c.digest(self.source))
        self.assertEqual(self.converted['derivation']['source_record'],self.source)
        registry={'format':'crucible-attack-reviews-v1','reviews':[]}
        comparison=model.compare(self.source,self.converted,registry)
        self.assertFalse(comparison['same_comparison_model'])
        self.assertFalse(comparison['comparable_attack_bounds'])
        self.assertIsNone(comparison['smaller_documented_budget'])
        relabeled=copy.deepcopy(self.source);relabeled['comparison_model_sha256']=model.MODEL_SHA256
        with self.assertRaises(ValueError):model.validate(relabeled)
        long_id=copy.deepcopy(self.source);long_id['id']='a'*80
        self.assertLessEqual(len(ram.from_circuit(long_id)['id']),80)

    def test_conversion_cannot_improve_cost_success_or_remove_premises(self):
        mutations=[
            lambda r:r['cost'].update(online_gates='1'),
            lambda r:r['success'].update(probability_lower_bound={'numerator':'1','denominator':'1'}),
            lambda r:r['dependencies'].pop(0),
            lambda r:r['derivation'].update(source_record_sha256='0'*64),
            lambda r:r['derivation'].update(source_record=self.converted),
            lambda r:r['artifacts'].pop(0),
        ]
        for mutate in mutations:
            record=copy.deepcopy(self.converted);mutate(record)
            with self.assertRaises(ValueError):model.validate(record)

    def test_source_review_is_not_inherited_and_withdrawal_blocks_conversion(self):
        registry={'format':'crucible-attack-reviews-v1','reviews':[{
            'record_sha256':c.digest(self.source),'decision':'accepted',
            'reviewer':'synthetic fixture','review_reference':'test only'}]}
        self.assertEqual(model.review_status(self.converted,registry),'pending')
        registry['reviews'].append({**registry['reviews'][0],'record_sha256':c.digest(self.converted)})
        self.assertEqual(model.review_status(self.converted,registry),'accepted')
        registry['reviews'][0]['decision']='withdrawn'
        self.assertEqual(model.review_status(self.converted,registry),'source-withdrawn')
        self.assertFalse(model.compare(self.converted,self.converted,registry)['comparable_attack_bounds'])

    def test_memory_operations_enter_total_and_require_storage_bound(self):
        record=copy.deepcopy(self.converted);record['derivation']=None
        record['dependencies'].append({'id':'fixture','status':'unproved','statement':'Synthetic accounting fixture; no new attack proof.'})
        record['cost'].update(preprocessing_gates='10',online_gates='20',preprocessing_read_bits='3',preprocessing_write_bits='5',online_read_bits='7',online_write_bits='11',live_bits_upper_bound='256')
        result=model.validate(record)
        self.assertEqual(result['total_gates_upper_bound'],'56')
        self.assertEqual(result['elementary_bit_operations_upper_bound'],'30')
        self.assertEqual(result['memory_read_bits_upper_bound'],'10')
        self.assertEqual(result['memory_write_bits_upper_bound'],'16')
        for memory in (None,'0'):
            record['cost']['live_bits_upper_bound']=memory
            with self.assertRaises(ValueError):model.validate(record)

    def test_each_projection_uses_only_its_named_model(self):
        for name,sha in [('ram',model.MODEL_SHA256),('circuit',model.CIRCUIT_MODEL_SHA256)]:
            projection=report.project(model_name=name)
            self.assertEqual(projection['model_sha256'],sha)
            self.assertEqual(projection['summary']['proof_records'],200)
            self.assertTrue(all(x['record']['comparison_model_sha256']==sha for x in projection['records']))

    def test_proposal_retains_conversion_sources_and_both_model_definitions(self):
        package=proposals.dossier('teaching-dh-kem','7')
        self.assertEqual(set(package['security_models']),{model.MODEL_SHA256,model.CIRCUIT_MODEL_SHA256})
        for sha,definition in package['security_models'].items():self.assertEqual(c.digest(definition),sha)
        paths={pin['path'] for pin in package['inventory']}
        self.assertIn('security/proofs/circuit-to-ram-v1.txt',paths)
        self.assertIn('security/proofs/dh-bsgs-v1.txt',paths)
        self.assertTrue(all(r['derivation']['source_record'] for r in package['security_records']))


if __name__=='__main__':unittest.main()
