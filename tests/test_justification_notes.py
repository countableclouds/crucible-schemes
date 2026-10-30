import copy
import importlib.util
import unittest
from unittest.mock import patch

from crucible_schemes import catalogue as c
from crucible_security import assurance


spec = importlib.util.spec_from_file_location('research_audit', c.ROOT/'scripts/audit_research.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class JustificationNotesTests(unittest.TestCase):
    def setUp(self):
        self.bundle = c.read(c.ROOT/'research/justifications/bundle.json')
        self.index = c.read(c.ROOT/'research/justifications/index.json')
        self.note = next(r for r in self.bundle['claims'] if r['id'] == 'note-hqc-agreement-v1')
        self.subject = next(r for r in self.bundle['claims'] if r['id'] == self.note['payload']['about']['id'])
        self.premise = next(a for a in self.bundle['assumptions'] if a['id'] == 'hqc-correlated-noise-domination-v1')

    def projection_with_refuted_premise(self):
        reviews = {'format': 'crucible-assurance-reviews-v1', 'reviews': [
            {'sha256': c.digest(self.premise), 'decision': 'refuted', 'reviewer': 'test authority', 'reference': 'test witness'}]}
        projection = assurance.project(self.bundle, accepted=[c.digest(a) for a in self.bundle['assumptions']], reviews=reviews)
        return {r['id']: r for r in projection['claims']}

    def test_examples_bind_to_exact_subjects_without_adding_numeric_claims(self):
        self.assertEqual(audit.audit_justifications(), 3)
        rows = assurance.project(self.bundle, accepted=[c.digest(a) for a in self.bundle['assumptions']])['claims']
        notes = [r for r in rows if r['id'].startswith('note-')]
        self.assertEqual(len(notes), 3)
        self.assertTrue(all(not r['numeric_graph_eligible'] for r in notes))

    def test_explanatory_note_survives_rejection_of_subject_premise(self):
        rows = self.projection_with_refuted_premise()
        self.assertEqual(rows[self.subject['id']]['blocked_by'], [self.premise['id']])
        self.assertEqual(rows[self.note['id']]['blocked_by'], [])
        self.assertEqual(rows[self.note['id']]['premises'], [])
        self.assertEqual(self.note['payload']['about'], assurance.ref(self.subject))

    def test_a_notes_actual_logical_dependencies_still_propagate(self):
        self.note['requires']['assumptions'] = [assurance.ref(self.premise)]
        rows = self.projection_with_refuted_premise()
        self.assertEqual(rows[self.note['id']]['blocked_by'], [self.premise['id']])

    def run_audit_with(self, index, bundle=None):
        original = c.read
        def read(path, *args, **kwargs):
            name = str(path)
            if name.endswith('research/justifications/index.json'): return index
            if bundle is not None and name.endswith('research/justifications/bundle.json'): return bundle
            return original(path, *args, **kwargs)
        with patch.object(c, 'read', side_effect=read):
            return audit.audit_justifications()

    def test_rejects_changed_subject_body_relation_and_duplicate_note(self):
        for case in ('subject', 'body', 'relation', 'duplicate'):
            index = copy.deepcopy(self.index)
            if case == 'subject': index['notes'][0]['about'] = index['notes'][1]['about']
            elif case == 'body': index['notes'][0]['body'] = index['notes'][1]['body']
            elif case == 'relation': index['notes'][0]['relation'] = 'automatically-proves-false'
            else: index['notes'].append(copy.deepcopy(index['notes'][0]))
            with self.assertRaises(ValueError): self.run_audit_with(index)

    def test_a_challenge_can_target_an_assumption_without_becoming_a_verdict(self):
        entry = next(n for n in self.index['notes'] if n['id'] == self.note['id'])
        self.note['payload']['about'] = entry['about'] = assurance.ref(self.premise)
        self.note['payload']['relation'] = entry['relation'] = 'challenges'
        entry['claim'] = assurance.ref(self.note)
        self.index['bundle_sha256'] = c.digest(self.bundle)
        self.assertEqual(self.run_audit_with(self.index, self.bundle), 3)
        projection = assurance.project(self.bundle, accepted=[c.digest(a) for a in self.bundle['assumptions']])
        subject = next(r for r in projection['claims'] if r['id'] == self.subject['id'])
        self.assertEqual(subject['blocked_by'], [])
        self.assertEqual(subject['review'], 'pending')
        self.assertTrue(subject['numeric_graph_eligible'])


if __name__ == '__main__': unittest.main()
