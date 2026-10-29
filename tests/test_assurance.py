import copy
from fractions import Fraction
import hashlib
from itertools import combinations
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c
from crucible_schemes.scaffold import create
from crucible_security import assurance as a, assurance_report, circuits, correctness, keyspace, model, sponge
from upstream.crucible import module_compressed_v4_core as ml
from upstream.crucible import lattice_frodo_v3 as frodo


class AssuranceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.coverage = assurance_report.build_bundle()
        cls.hqc = next(r for r in cls.bundle['claims'] if r['kind'] == 'correctness-bound' and r['target']['scheme'] == 'hqc')
        cls.dh = next(r for r in cls.bundle['claims'] if r['kind'] == 'correctness-bound' and r['target']['scheme'] == 'teaching-dh-kem')
        cls.attack = next(r for r in cls.bundle['claims'] if r['kind'] == 'attack-bound' and r['target']['scheme'] == 'ml-kem')
        cls.premises = [x for x in cls.bundle['assumptions'] if x['id'].startswith('hqc-')]

    def small(self):
        return copy.deepcopy({'format': a.FORMAT, 'assumptions': self.premises, 'claims': [self.hqc, self.dh]})

    def test_cross_family_actual_coverage_and_explicit_gaps(self):
        checked = a.validate(self.bundle)
        baseline = a.project(self.bundle)
        selected = a.project(self.bundle, accepted=[c.digest(x) for x in self.bundle['assumptions']])
        self.assertEqual(len(checked['claims']), 512)
        self.assertEqual(len(self.coverage), 395)
        self.assertEqual(sum(r['correctness_claim'] is not None for r in self.coverage), 119)
        self.assertEqual(len(a.envelope(baseline)), 264)
        self.assertEqual(len(a.envelope(selected)), 330)
        self.assertFalse(any(r['numeric_graph_eligible'] for r in selected['claims'] if r['kind'] in {'native-attack-prediction', 'qualitative-claim'}))
        reviewed = a.project(self.small(), accepted=[c.digest(x) for x in self.premises], reviewed_only=True)
        self.assertFalse(any(r['numeric_graph_eligible'] for r in reviewed['claims']))

    def test_changed_assumption_and_target_cannot_inherit_old_binding(self):
        b = self.small(); b['assumptions'][0]['statement'] += ' Changed.'
        with self.assertRaisesRegex(ValueError, 'changed evidence dependency'): a.validate(b)
        b = self.small(); b['claims'][0]['target']['protocol_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'Changed claim target'): a.validate(b)
        b = self.small(); b['assumptions'][0]['scope']['protocols'] = ['0'*64]
        b['claims'][0]['requires']['assumptions'][0] = a.ref(b['assumptions'][0])
        with self.assertRaisesRegex(ValueError, 'another protocol'): a.validate(b)

    def test_transitive_withdrawal_and_no_unrelated_invalidation(self):
        b = self.small(); child = copy.deepcopy(b['claims'][0]); child['id'] = 'derived-test-claim'
        child['requires'] = {'assumptions': [], 'claims': [a.ref(b['claims'][0])]}
        b['claims'].append(child)
        accepted = [c.digest(x) for x in b['assumptions']]
        self.assertTrue(all(r['numeric_graph_eligible'] for r in a.project(b, accepted=accepted)['claims']))
        for refuted in (b['assumptions'][0], b['claims'][0]):
            reviews = {'format': 'crucible-assurance-reviews-v1', 'reviews': [
                {'sha256': c.digest(refuted), 'decision': 'refuted', 'reviewer': 'test authority', 'reference': 'test witness'}]}
            rows = a.project(b, accepted=accepted, reviews=reviews)['claims']
            self.assertFalse(rows[0]['numeric_graph_eligible']); self.assertTrue(rows[1]['numeric_graph_eligible'])
            self.assertFalse(rows[2]['numeric_graph_eligible'])
        rows = a.project(b, accepted=accepted[:1])['claims']
        self.assertFalse(rows[0]['numeric_graph_eligible']); self.assertFalse(rows[2]['numeric_graph_eligible'])
        self.assertEqual(len(rows[2]['premises']), 2)

    def test_review_is_external_and_version_specific(self):
        b = self.small(); b['claims'][0]['review'] = 'accepted'
        with self.assertRaises(ValueError): a.validate(b)
        b = self.small()
        reviews = {'format': 'crucible-assurance-reviews-v1', 'reviews': [
            {'sha256': c.digest(b['claims'][1]), 'decision': 'accepted', 'reviewer': 'test authority', 'reference': 'test argument'}]}
        self.assertTrue(a.project(b, reviews=reviews, reviewed_only=True)['claims'][1]['numeric_graph_eligible'])
        b['claims'][1]['statement'] += ' A new version.'
        self.assertFalse(a.project(b, reviews=reviews, reviewed_only=True)['claims'][1]['numeric_graph_eligible'])
        reviews['reviews'] *= 2
        with self.assertRaisesRegex(ValueError, 'duplicate reviewed'): a.project(b, reviews=reviews)
        with self.assertRaises(ValueError): a.project(b, accepted=['hqc-finite-xof-transfer-v1'])

    def test_same_number_different_correctness_game_not_comparable(self):
        b = {'format': a.FORMAT, 'assumptions': [], 'claims': [copy.deepcopy(self.dh)]}
        other = copy.deepcopy(self.dh); other['id'] = 'per-key-test'
        other['payload']['experiment']['quantifiers'] = 'For every fixed valid recipient key.'
        b['claims'].append(other)
        with self.assertRaisesRegex(ValueError, 'experiment hash'): a.validate(b)
        other['payload']['experiment_sha256'] = c.digest(other['payload']['experiment'])
        self.assertEqual(len(a.envelope(a.project(b))), 2)
        b['claims'][0]['payload']['honest_abort_upper_bound'] = {'numerator': '2', 'denominator': '1'}
        with self.assertRaises(ValueError): a.validate(b)

    def test_unproved_attack_premise_cannot_be_dropped_or_reworded(self):
        r = copy.deepcopy(self.attack)
        premise = {'id': 'test-premise', 'role': 'attack-success', 'statement': 'A deliberately additional test premise.',
                   'scope': {'protocols': [r['target']['protocol_sha256']], 'experiment': model.MODEL_SHA256},
                   'informativeness': 'structural', 'challenge': 'Test challenge.'}
        r['payload']['bound']['dependencies'].append({'id': premise['id'], 'statement': premise['statement'], 'status': 'unproved'})
        b = {'format': a.FORMAT, 'assumptions': [premise], 'claims': [r]}
        with self.assertRaisesRegex(ValueError, 'premise must be preserved'): a.validate(b)
        r['requires']['assumptions'] = [a.ref(premise)]
        self.assertFalse(a.project(b)['claims'][0]['numeric_graph_eligible'])
        self.assertTrue(a.project(b, accepted=[c.digest(premise)])['claims'][0]['numeric_graph_eligible'])
        r['payload']['bound']['dependencies'][-1]['statement'] += ' Weaker.'
        with self.assertRaisesRegex(ValueError, 'premise must be preserved'): a.validate(b)

    def test_claim_cycle_rejected_even_before_semantic_proof_review(self):
        b = {'format': a.FORMAT, 'assumptions': [], 'claims': [copy.deepcopy(self.dh)]}
        b['claims'][0]['requires']['claims'] = [{'id': b['claims'][0]['id'], 'sha256': '0'*64}]
        # Hash fixed points cannot ordinarily be constructed; bypass hashing
        # only here to exercise the independent graph cycle safeguard.
        with patch.object(a, 'ref', side_effect=lambda node: {'id': node['id'], 'sha256': '0'*64}):
            with self.assertRaisesRegex(ValueError, 'Circular'): a.validate(b)

    def test_new_family_names_do_not_select_security_or_correctness_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); create('unseen-family', 'Schema fixture', root)
            d = c.construction('unseen-family', root=root); cfg = c.select(d, parameters={'n': 17})
            r = copy.deepcopy(self.dh)
            r['target'] = {'scheme': d['scheme'], 'release': d['release'], 'configuration': cfg['id'],
                           'parameters': cfg['parameters'], 'specification_sha256': d['specification_sha256'],
                           'protocol_sha256': model.protocol_identity(d, cfg, root)}
            (root/'argument.txt').write_text('Schema fixture only. Trivial probability upper bound of one; no implementation or mathematical validation is asserted.')
            pin = model.file_pin('argument.txt', root)
            r['derivation'] = {'kind': 'supplied-argument', 'argument': pin, 'artifacts': [pin]}
            r['payload']['failure_upper_bound'] = model.rational(Fraction(1))
            b = {'format': a.FORMAT, 'assumptions': [], 'claims': [r]}
            self.assertEqual(len(a.envelope(a.project(b, root=root))), 1)
            self.assertFalse(a.project(b, root=root, reviewed_only=True)['claims'][0]['numeric_graph_eligible'])

    def test_proposal_annex_contains_complete_scoped_closure(self):
        annex = a.proposal_annex(self.bundle, 'hqc', 'modeled-research-v3')
        self.assertEqual(len(annex['bundle']['claims']), 66)
        self.assertEqual(len(annex['bundle']['assumptions']), 2)
        self.assertEqual(annex['bundle_sha256'], c.digest(annex['bundle']))
        self.assertTrue(all(not r['numeric_graph_eligible'] for r in a.project(annex['bundle'])['claims']))


class CircuitAndCorrectnessTests(unittest.TestCase):
    def test_sha3_padding_and_count_against_independent_hashlib(self):
        for width, reference, rate in [(256, hashlib.sha3_256, 136), (512, hashlib.sha3_512, 72)]:
            for length in (0, rate-1, rate, rate+1, 2*rate-1):
                message = bytes((i*17+3) % 256 for i in range(length))
                g = circuits.Gates()
                self.assertEqual(sponge.sha3(g, message, width), reference(message).digest())
                self.assertEqual(g.count, sponge.sha3_gates(length, width))

    def test_key_support_attack_real_transcript_and_actual_gate_count(self):
        d = c.construction('ml-kem', 'compressed-research-v4'); cfg = d['configurations'][0]
        p = ml.Parameters(8, 2, 3)
        pk, sk = ml.keygen_internal(p, bytes(32), bytes([1])*32)
        ct, key = ml.encapsulate_internal(p, pk, b'\x97')
        g = circuits.Gates()
        self.assertEqual(keyspace.membership(g, pk, key, cfg['parameters']), 1)
        bound = keyspace.instantiate(d, cfg)
        self.assertEqual(g.count, int(model.validate(bound)['total_gates_upper_bound']))
        self.assertEqual(ml.decapsulate(p, sk, ct), key)
        public_domain, domain = keyspace.domains(cfg['parameters'])
        h = hashlib.sha3_256(public_domain+pk).digest()
        support = {hashlib.sha3_512(domain+bytes([m])+h).digest()[:32] for m in range(256)}
        self.assertIn(key, support)
        exact_win_for_this_pk = 1-Fraction(len(support), 1<<257)
        self.assertGreaterEqual(exact_win_for_this_pk, model.probability(bound['success']['probability_lower_bound']))
        endpoint = keyspace.instantiate(d, d['configurations'][-1])
        self.assertFalse(model.validate(endpoint)['meets_success_target'])

    def test_ntt_represents_negacyclic_products_at_proved_degrees(self):
        for n in (8, 16):
            for i in range(n):
                left = [int(k == i) for k in range(n)]
                self.assertEqual(ml.inverse_ntt(ml.ntt(left)), left)
                for j in range(n):
                    right = [int(k == j) for k in range(n)]
                    product = ml.inverse_ntt(ml.multiply_ntts(ml.ntt(left), ml.ntt(right)))
                    expected = [0]*n; expected[(i+j) % n] = 1 if i+j < n else 3328
                    self.assertEqual(product, expected)

    def test_module_support_decoding_all_errors_in_claimed_interval(self):
        d = c.construction('ml-kem', 'compressed-research-v4')
        for cfg, radius in zip(d['configurations'][:2], (442, 778)):
            support = correctness.module_support(cfg['parameters'])
            self.assertEqual(support['residual_radius'], radius)
            for bit in (0, 1):
                encoded = ml.decompress(bit, 1)
                for error in range(-radius, radius+1): self.assertEqual(ml.compress(encoded+error, 1), bit)
        self.assertFalse(correctness.module_support(d['configurations'][2]['parameters'])['sufficient_for_zero_failure'])

    def test_frodo_full_sampler_support_and_rounding(self):
        noise = frodo.sample_words(b''.join(w.to_bytes(2, 'little') for w in range(65536)))
        self.assertEqual((min(noise), max(noise)), (-12, 12))
        radius = 2*8*max(map(abs, noise))**2+12
        self.assertEqual(radius, 2316)
        for symbol in range(4):
            for error in range(-radius, radius+1):
                value = (symbol<<13)+error
                self.assertEqual((((value % 32768)+4096)>>13) & 3, symbol)

    def test_fixed_parity_counterexample_matches_exhaustive_toy_noise(self):
        def multiply(x, y, n):
            out = 0
            for i in range(n):
                if (x>>i)&1:
                    for j in range(n):
                        if (y>>j)&1: out ^= 1<<((i+j) % n)
            return out
        n=7; weight2=[sum(1<<i for i in pair) for pair in combinations(range(n),2)]
        # Exhaust all x,y and both random weight-2 factors. The weight-2
        # error itself always has even parity, independent of its position.
        for x in (1<<i for i in range(n)):
            for y in (1<<i for i in range(n)):
                for r1 in weight2:
                    for r2 in weight2:
                        self.assertEqual((multiply(x,r2,n)^multiply(y,r1,n)^weight2[0]).bit_count() % 2, 0)
        witness = correctness.parity_counterexample()
        self.assertEqual(model.probability(witness['actual_odd_parity_probability']), 0)
        self.assertGreater(model.probability(witness['iid_odd_parity_probability']), 0)


if __name__ == '__main__': unittest.main()
