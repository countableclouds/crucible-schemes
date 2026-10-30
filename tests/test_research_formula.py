import copy
from fractions import Fraction
from html.parser import HTMLParser
from pathlib import Path
import random
import unittest

from crucible_schemes import catalogue as c
from crucible_security import assumptions_draft as draft, model, research_formula as f


class FormulaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.summary, cls.projections = draft.build()

    def small(self, name='hqc'):
        """Exact dependency closure for one example; includes nonlogical readings."""
        source = self.bundle
        checked = f.validate(source)
        statement = checked['statements'][self.summary['examples'][name]['id']]
        args = [a for a in source['arguments'] if a['conclusion'] == f.ref(statement)]
        ss = {statement['id']}; rr = set()
        for a in args:
            aa, ar, st = checked['closure'][a['id']]
            ss |= aa | st; rr |= ar
        chosen = {'statements': ss, 'arguments': rr}
        return copy.deepcopy({**source,
            **{kind: [n for n in source[kind] if n['id'] in ids] for kind, ids in chosen.items()},
            'readings': [r for r in source['readings'] if r['about']['id'] in ss | rr],
            'evidence': [r for r in source['evidence'] if r['about']['id'] in ss | rr]})

    def assumed(self, bundle):
        return [c.digest(n) for n in bundle['statements'] if n['value']['kind'] in ('hypothesis', 'open-hypothesis')]

    def test_real_examples_and_separate_numeric_lanes(self):
        s = self.summary
        self.assertEqual((s['default_common_points'], s['conditional_common_points']), (55, 121))
        self.assertEqual((s['native_predictions'], s['conditional_native_points']), (80, 160))
        self.assertEqual(s['reviewed_common_points'], 0)
        self.assertEqual(s['security_lower_bound_points'], 0)
        self.assertEqual(s['hypothetical_hqc_withdrawal_removed_common_points'], 66)
        rows = self.projections['projection-conditional.json']['routes']
        self.assertFalse(any(r['common_graph_eligible'] for r in rows if r['lane'] and r['lane'].startswith('native-')))
        attacks = [r for r in rows if r['lane'] == 'kem-attack-upper']
        self.assertEqual(len(attacks), 6)
        self.assertEqual(sum(r['common_graph_eligible'] for r in attacks), 5)

    def test_native_probability_is_exact_adjusted_lower_endpoint(self):
        b = self.small('native')
        a = next(a for a in b['arguments'] if a['application'].get('native_record'))
        r = a['application']['native_record']
        p = Fraction(r['native']['intervals']['prob2']['lower'])
        for s in b['statements']:
            if s['value']['kind'] == 'native-attack':
                self.assertEqual(model.probability(s['value']['recovery_probability_lower_bound']), p)
                self.assertEqual(s['value']['cost_gates_upper_bound'], r['native']['cost_gates'])
        projection = f.project(b, accepted=self.assumed(b))
        self.assertEqual(sum(r['native_view_eligible'] for r in projection['routes']), 2)
        self.assertFalse(any(r['common_graph_eligible'] for r in projection['routes']))

    def test_distinct_distributions_cannot_share_a_native_model_identity(self):
        b = self.small('native')
        target = next(s for s in b['statements'] if s['value'].get('distribution') == 'target-goppa')
        uniform = next(s for s in b['statements'] if s['value'].get('distribution') == 'uniform-systematic')
        target['scope']['model'] = uniform['scope']['model']
        with self.assertRaisesRegex(ValueError, 'Native target/model mismatch'):
            f.validate(b)

    def test_reader_has_real_sections_and_local_artifact_links(self):
        class Reader(HTMLParser):
            def __init__(self):
                super().__init__(); self.ids = set(); self.links = []; self.scripts = 0; self.details = 0
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if 'id' in attrs:
                    if attrs['id'] in self.ids: raise AssertionError('Duplicate reader ID')
                    self.ids.add(attrs['id'])
                if tag == 'a': self.links.append(attrs['href'])
                if tag == 'script': self.scripts += 1
                if tag == 'details': self.details += 1
        parser = Reader(); parser.feed(draft.reader(self.bundle, self.summary)); parser.close()
        self.assertEqual(parser.scripts, 0)
        self.assertEqual(parser.details, 5)
        for link in parser.links:
            if link.startswith('#'):
                self.assertIn(link[1:], parser.ids)
            else:
                self.assertTrue((c.ROOT / 'reports/assumptions-draft' / link).is_file())

    def test_one_native_transfer_failure_preserves_uniform_route(self):
        b = self.small('native')
        transfer = next(s for s in b['statements'] if s['id'].startswith('cat-transfer-'))
        rows = f.project(b, accepted=self.assumed(b), reviews=[{
            'sha256': c.digest(transfer), 'decision': 'refuted', 'reviewer': 'test', 'reference': 'hypothetical'}])['routes']
        self.assertEqual([r['native_view_eligible'] for r in rows], [True, False])

    def test_reading_edit_does_not_revise_mathematics(self):
        b = self.small()
        identities = [f.ref(s) for s in b['statements']]
        b['readings'][0]['meaning'] += ' Editorial clarification.'
        f.validate(b)
        self.assertEqual([f.ref(s) for s in b['statements']], identities)
        b['statements'][0]['assertion'] += ' Different mathematics.'
        with self.assertRaisesRegex(ValueError, 'changed exact reference'):
            f.validate(b)

    def test_scope_and_derived_argument_must_match(self):
        b = self.small('rsa_correctness')
        root = next(s for s in b['statements'] if s['value']['kind'] == 'correctness')
        a = next(a for a in b['arguments'] if a['conclusion'] == f.ref(root))
        other = copy.deepcopy(a); other['id'] = 'wrong-conclusion-argument'; other['premises'] = []
        b['arguments'].append(other)
        a['premises'][0]['via'] = f.ref(other)
        with self.assertRaisesRegex(ValueError, 'different statement'):
            f.validate(b)
        b = self.small()
        h = next(s for s in b['statements'] if s['value']['kind'] == 'hypothesis')
        old = f.ref(h); h['scope']['protocols'] = ['0'*64]
        for a in b['arguments']:
            for p in a['premises']:
                if p['statement'] == old: p['statement'] = f.ref(h)
        for reading in b['readings']:
            if reading['about'] == old: reading['about'] = f.ref(h)
        with self.assertRaisesRegex(ValueError, 'another protocol'):
            f.validate(b)

    def test_evidence_about_does_not_refute_or_inherit_premises(self):
        b = self.small()
        target = next(s for s in b['statements'] if s['value']['kind'] == 'correctness')
        b['evidence'][0]['relation'] = 'challenges'
        rows = f.project(b, accepted=self.assumed(b))['routes']
        self.assertTrue(rows[0]['common_graph_eligible'])
        rows = f.project(b, accepted=self.assumed(b), reviews=[{
            'sha256': c.digest(target), 'decision': 'refuted', 'reviewer': 'test', 'reference': 'hypothetical'}])['routes']
        self.assertFalse(rows[0]['common_graph_eligible'])
        self.assertEqual(b['evidence'][0]['relation'], 'challenges')

    def test_open_hypotheses_cannot_be_accepted_into_numbers(self):
        b = self.small('security')
        rows = f.project(b, accepted=self.assumed(b))['routes']
        main = next(r for r in rows if r['conclusion']['id'] == self.summary['examples']['security']['id'])
        self.assertTrue(main['unfilled'])
        self.assertFalse(main['conditional_route_available'])
        self.assertFalse(any(r['common_graph_eligible'] for r in rows))

    def test_review_applies_to_exact_argument_version(self):
        b = self.small('attack'); a = b['arguments'][0]
        reviews = [{'sha256': c.digest(a), 'decision': 'accepted', 'reviewer': 'test', 'reference': 'hypothetical'}]
        self.assertTrue(f.project(b, reviews=reviews, reviewed_only=True)['routes'][0]['common_graph_eligible'])
        a['application']['new_scope_explanation'] = 'This changes the application and its review identity.'
        self.assertFalse(f.project(b, reviews=reviews, reviewed_only=True)['routes'][0]['common_graph_eligible'])

    def test_alternative_arguments_are_not_conjoined(self):
        b = self.small('attack'); original = b['arguments'][0]; s = b['statements'][0]
        for label in ('one', 'two'):
            h = {'id': 'hypothesis-' + label, 'assertion': 'Test-only alternative premise ' + label,
                 'quantifiers': 'For this test application.', 'scope': copy.deepcopy(s['scope']), 'value': {'kind': 'hypothesis'}}
            b['statements'].append(h)
            a = copy.deepcopy(original); a['id'] = 'alternative-' + label
            a['premises'] = [{'statement': f.ref(h), 'mode': 'assumed', 'via': None}]
            b['arguments'].append(a)
        chosen = next(n for n in b['statements'] if n['id'] == 'hypothesis-one')
        rows = f.project(b, accepted=[c.digest(chosen)])['routes']
        self.assertEqual([r['common_graph_eligible'] for r in rows], [True, True, False])
        self.assertEqual([len(r['assumed']) for r in rows], [0, 1, 1])

    def test_refuting_shared_rsa_lemma_hits_only_its_routes(self):
        b = self.bundle
        lemma = next(s for s in b['statements'] if s['id'] == 'rsa-v4-permutation')
        rows = f.project(b, accepted=self.assumed(b), reviews=[{
            'sha256': c.digest(lemma), 'decision': 'refuted', 'reviewer': 'test', 'reference': 'hypothetical'}])['routes']
        self.assertFalse(any(r['common_graph_eligible'] for r in rows if r['conclusion']['id'].startswith('rsa-')))
        self.assertEqual(sum(r['common_graph_eligible'] for r in rows), 71)

    def test_declared_unproved_attack_premise_cannot_be_dropped(self):
        b = self.small('attack'); s = b['statements'][0]; old = f.ref(s)
        bound = s['value']['bound']
        # The imported RAM record embeds a pinned circuit record. A new unproved
        # obligation is added consistently to both forms of the same supplied proof.
        dependency = {'id': 'test-extra-premise', 'status': 'unproved', 'statement': 'A required test-only assertion.'}
        source = bound['derivation']['source_record']
        bound['dependencies'].insert(len(source['dependencies']), dependency)
        source['dependencies'].append(copy.deepcopy(dependency))
        bound['derivation']['source_record_sha256'] = c.digest(source)
        for a in b['arguments']:
            if a['conclusion'] == old: a['conclusion'] = f.ref(s)
        for r in b['readings'] + b['evidence']:
            if r['about'] == old: r['about'] = f.ref(s)
        with self.assertRaisesRegex(ValueError, 'imported attack premise was dropped'):
            f.validate(b)


class RSAArgumentSanityTests(unittest.TestCase):
    def test_all_residues_including_nonunits(self):
        for p, q in ((3, 5), (5, 11), (7, 13), (11, 17)):
            n = p*q; e = 65537; d = pow(e, -1, (p-1)*(q-1))
            self.assertEqual(len({pow(z, e, n) for z in range(n)}), n)
            for z in range(n):
                self.assertEqual(pow(pow(z, e, n), d, n), z)

    def test_lazy_simulator_matches_true_decapsulation_in_both_orders(self):
        # A finite transcript sanity check, not a proof of arbitrary adversaries.
        n, e, d = 15, 3, 3
        rng = random.Random(814)
        for _ in range(120):
            true_table, canonical, other = {}, {}, {}
            true_draw = random.Random(91); sim_draw = random.Random(91)
            def get(table, key, draw):
                if key not in table: table[key] = draw.getrandbits(16)
                return table[key]
            def true_h(c0, z):
                return get(true_table, (c0, z), true_draw)
            def sim_h(c0, z):
                if 0 <= z < n and 0 <= c0 < n and pow(z, e, n) == c0:
                    return get(canonical, c0, sim_draw)
                return get(other, (c0, z), sim_draw)
            queries = [('h', c0, pow(c0, d, n)) for c0 in range(n)]
            queries += [('d', c0, 0) for c0 in range(n)]
            queries += [('h', rng.randrange(n+2), rng.randrange(n+2)) for _ in range(30)]
            rng.shuffle(queries)
            for kind, c0, z in queries:
                expected = true_h(c0, pow(c0, d, n)) if kind == 'd' else true_h(c0, z)
                observed = get(canonical, c0, sim_draw) if kind == 'd' else sim_h(c0, z)
                self.assertEqual(observed, expected)

    def test_preamble_hit_term_cannot_be_discarded(self):
        n = 15; queried = {0, 1, 2}
        self.assertEqual(Fraction(sum(c in queried for c in range(n)), n), Fraction(1, 5))
        # If a previous decapsulation guesses c*, comparing its returned key to
        # the challenge key distinguishes without an H query. This is the loss.
        for q in (0, 1, 2**64):
            cap = f.rsa_win_upper(Fraction(1, 4), q, 3072)
            self.assertEqual(cap, min(Fraction(1), Fraction(5, 8) + Fraction(q, 1 << 3072)))
        self.assertEqual(f.rsa_win_upper(Fraction(1, 4), 2**64, 32), 1)
        for cap in (-1, 1.1, Fraction(2)):
            with self.assertRaises(ValueError): f.rsa_win_upper(cap, 0, 32)

    def test_average_success_does_not_imply_independent_same_instance_restarts(self):
        # Half the instances are always easy, half impossible. Each attempt has
        # average success 1/2, but any number of restarts still succeeds only 1/2.
        actual = Fraction(1, 2)
        unjustified = 1 - (1-actual)**3
        self.assertEqual(unjustified, Fraction(7, 8))
        self.assertLess(actual, unjustified)


if __name__ == '__main__':
    unittest.main()
