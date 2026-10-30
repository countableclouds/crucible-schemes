import copy
from fractions import Fraction
import hashlib
import itertools
import json
import random
import unittest

from crucible_schemes import catalogue as c
from crucible_security import bounds, circuits as g, dashboard, model, report


class CircuitTests(unittest.TestCase):
    def test_unsigned_products_and_division_with_unequal_widths(self):
        for w in range(1,5):
            for a in range(1<<w):
                for b in range(1<<w):
                    machine=g.Gates()
                    result=g.unsigned_product(machine,g.bits(a,w),g.bits(b,w))
                    self.assertEqual(g.integer(result),a*b% (1<<w))
                    self.assertEqual(machine.count,6*w*w)
        for u,v in ((1,1),(2,4),(4,2),(5,5)):
            for a in range(1<<u):
                for b in range(1,1<<v):
                    machine=g.Gates()
                    q,r=g.divide(machine,g.bits(a,u),g.bits(b,v))
                    self.assertEqual((g.integer(q),g.integer(r)),divmod(a,b))
                    self.assertEqual(machine.count,g.division_gates(u,v))

    def test_arithmetic_all_small_residues(self):
        for p in range(2,12):
            w=p.bit_length()
            for a in range(p):
                for b in range(p):
                    machine=g.Gates()
                    self.assertEqual(g.integer(g.mul_mod(machine,g.bits(a,w),g.bits(b,w),g.bits(p,w))),a*b%p)
                    self.assertEqual(machine.count,g.mul_mod_gates(w))

    def test_sha256_independent_vectors_and_block_boundaries(self):
        for message in (b'',b'abc',b'a'*55,b'a'*56,bytes(range(128))):
            machine=g.Gates()
            self.assertEqual(g.sha256(machine,message),hashlib.sha256(message).digest())
            self.assertEqual(machine.count,g.sha256_gates(len(message)))

    def test_sorting_network_binary_exhaustion_and_payload_integrity(self):
        for inputs in itertools.product((0,1),repeat=8):
            machine=g.Gates()
            rows=[g.bits(x,1)+g.bits(i,3) for i,x in enumerate(inputs)]
            output=g.bitonic_sort(machine,rows,1)
            self.assertEqual([r[0] for r in output],sorted(inputs))
            self.assertEqual(sorted(g.integer(r[1:]) for r in output),list(range(8)))
            for row in output:self.assertEqual(row[0],inputs[g.integer(row[1:])])
        rng=random.Random(108)
        for size in (2,4,8,16):
            numbers=[rng.randrange(256) for _ in range(size)]
            result=g.bitonic_sort(g.Gates(),[g.bits(x,8) for x in numbers],8)
            self.assertEqual([g.integer(x) for x in result],sorted(numbers))

    def test_dh_both_algorithms_on_every_small_secret(self):
        for M in (1,2,3,4,5,10):
            m,j,n,b=g.bsgs_shape(M);w=5;C=g.mul_mod_gates(w);e=11-m%11
            l=n.bit_length()-1;d=2*b+1;v=w+2+b
            expected=(e.bit_length()+e.bit_count()+m+j-2)*C
            expected+=(n*l*(l+1)//4)*(6*(w+1)+1+6*v)+(n-1)*(3*(w+1)-1+2+12*b)
            expected+=5*d*(b+1)+d*(2*C+3*w)
            for x in range(1,M+1):
                for r in (1,3,7):
                    machine=g.Gates()
                    value=g.dh_bsgs_shared(machine,23,11,2,pow(2,x,23),pow(2,r,23),M,w)
                    self.assertEqual(value,pow(2,r*x,23))
                    self.assertEqual(machine.count,expected)
                    machine=g.Gates()
                    self.assertEqual(g.dh_shared(machine,23,2,pow(2,x,23),pow(2,r,23),M,w),value)
                    self.assertEqual(machine.count,M*(2*C+6*w-1))

    def test_rsa_unique_preimages_including_zero_and_nonunits(self):
        for exponent in (3,65537):
            for secret in range(15):
                machine=g.Gates()
                self.assertEqual(g.rsa_preimage(machine,15,pow(secret,exponent,15),exponent,4),secret)
                multiplications=exponent.bit_length()+exponent.bit_count()
                self.assertEqual(machine.count,16*(multiplications*g.mul_mod_gates(4)+15*4+1))
        machine=g.Gates()
        self.assertEqual(g.rsa_preimage(machine,15,pow(7,65537,15),65537,8,candidate_bits=4),7)
        self.assertEqual(machine.count,16*(19*g.mul_mod_gates(8)+15*8+1))

    def test_rsa_trial_division_exact_recovery_and_counts(self):
        # Fixed exponent primality is a premise of the inversion recipe.
        self.assertTrue(all(65537%d for d in range(2,257)))
        for modulus,w in ((15,4),(15,8),(21,5),(35,6),(77,8)):
            n=modulus.bit_length();wide=w+17
            expected=((1<<((n+1)//2))-2)*(g.division_gates(w,w)+6*w-1)
            expected+=g.division_gates(w,w)+2*(6*w+1)+6*w*w
            expected+=g.division_gates(w,17)+32*g.mul_mod_gates(17)+103
            expected+=6*wide*wide+5*wide+g.division_gates(wide,17)
            expected+=w*(2*g.mul_mod_gates(w)+3*w)
            # Includes zero, units and both kinds of nonunit.
            secrets=range(modulus) if modulus<=21 else (0,1,5,7,11,modulus-1)
            for secret in secrets:
                machine=g.Gates()
                recovered=g.rsa_trial_division(machine,modulus,pow(secret,65537,modulus),w,n)
                self.assertEqual(recovered,secret)
                self.assertEqual(machine.count,expected)


class BoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.definition=c.construction('teaching-dh-kem','7')
        cls.records=bounds.instantiate(cls.definition,cls.definition['configurations'][0])

    def test_recovery_conversion_requires_more_than_half_success(self):
        self.assertLess(model.recovery_to_win(Fraction(1,2),256),Fraction(3,4))
        self.assertEqual(model.recovery_to_win(Fraction(1),256),1-Fraction(1,1<<257))
        # Statistical correctness cannot justify arbitrary first-match recovery.
        transcript_keys=[1]+[0]*7
        first_success=Fraction(transcript_keys.count(transcript_keys[0]),8)
        map_success=Fraction(max(transcript_keys.count(k) for k in set(transcript_keys)),8)
        self.assertEqual(first_success,Fraction(1,8));self.assertEqual(map_success,Fraction(7,8))

    def test_exact_counts_and_proof_pins(self):
        for record in self.records:
            result=model.validate(record)
            self.assertTrue(result['meets_success_target'])
            self.assertFalse(result['unproved_dependencies'])
        self.assertLess(int(model.validate(self.records[1])['total_gates_upper_bound']),int(model.validate(self.records[0])['total_gates_upper_bound']))

    def test_no_implicit_units_model_or_success_conversion(self):
        for mutate in (
            lambda r:r.update(comparison_model_sha256='0'*64),
            lambda r:r['success'].update(kind='key-recovery-probability'),
            lambda r:r['cost'].update(kind='expected-work'),
            lambda r:r['cost'].update(decapsulation_queries=str((1<<64)+1)),
            lambda r:r['target'].update(configuration=self.definition['configurations'][0]['alias']),
            lambda r:r['proof'].update(sha256='0'*64),
            lambda r:r.update(reviewed=True),
        ):
            record=copy.deepcopy(self.records[0]);mutate(record)
            with self.assertRaises(ValueError):model.validate(record)

    def test_bounded_exact_expression_language(self):
        self.assertEqual(model.expression({'pow2':['3072']},{}),1<<3072)
        for value in (128,True,'01','-1','1.5',{'pow2':['4096']},{'eval':['__import__("os")']},{'ceil_div':['1','0']},{'sub':['1','2']}):
            with self.assertRaises(ValueError):model.expression(value,{})

    def test_reviews_bind_exact_record_and_withdrawals_are_not_promotions(self):
        a,b=self.records
        reviews={'format':'crucible-attack-reviews-v1','reviews':[]}
        result=model.compare(a,b,reviews)
        self.assertTrue(result['comparable_attack_bounds']);self.assertFalse(result['reviewed_comparison'])
        for r in (a,b):reviews['reviews'].append({'record_sha256':c.digest(r),'decision':'accepted','reviewer':'test-only-reviewer','review_reference':'synthetic fixture, not a real review'})
        self.assertTrue(model.compare(a,b,reviews)['reviewed_comparison'])
        changed=copy.deepcopy(a);changed['cost']['online_gates']={'add':[a['cost']['online_gates'],'1']}
        self.assertEqual(model.review_status(changed,reviews),'pending')
        reviews['reviews'][0]['decision']='withdrawn'
        self.assertFalse(model.compare(a,b,reviews)['reviewed_comparison'])
        self.assertFalse(model.compare(a,b,reviews)['comparable_attack_bounds'])
        self.assertIsNone(model.compare(a,b,reviews)['smaller_documented_budget'])

    def test_unproved_premise_and_weak_success_excluded_from_comparison(self):
        a,b=map(copy.deepcopy,self.records)
        reviews={'format':'crucible-attack-reviews-v1','reviews':[]}
        a['dependencies'][0]['status']='unproved'
        self.assertFalse(model.compare(a,b,reviews)['comparable_attack_bounds'])
        a=copy.deepcopy(self.records[0]);a['success']['probability_lower_bound']={'numerator':'1','denominator':'2'}
        self.assertFalse(model.compare(a,b,reviews)['comparable_attack_bounds'])

    def test_full_catalogue_coverage_and_honest_review_gaps(self):
        projection=report.project()
        self.assertEqual(projection['summary'],{'constructions':14,'configurations':395,'proof_records':306,'supplied_coverage':206,'reviewed_coverage':0})
        self.assertTrue(all(x['reviewed_bound'] is None for s in projection['series'] for x in s['configurations']))
        for s in projection['series']:
            if s['scheme'] not in {'teaching-dh-kem','rsa-kem','classic-mceliece','dhkem-x25519'}:
                self.assertTrue(all(x['supplied_bound'] is None for x in s['configurations']))

    def test_dashboard_escapes_untrusted_text(self):
        source=dashboard.render({'label':'</script><img src=x onerror=alert(1)>'})
        self.assertNotIn('</script><img',source)
        embedded=source.split('<script id="data" type="application/json">',1)[1].split('</script>',1)[0]
        self.assertEqual(json.loads(embedded)['label'],'</script><img src=x onerror=alert(1)>')


if __name__=='__main__':unittest.main()
