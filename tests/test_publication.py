"""The main website binding must be complete, explicit and reproducible."""
from copy import deepcopy
import unittest
from unittest.mock import patch
from crucible_schemes import publication as p


class PublicationTests(unittest.TestCase):
    def test_all_approved_bindings_resolve_to_complete_routes(self):
        entries = p.registry()
        self.assertEqual(len(entries), 14)
        self.assertEqual(sum(len(x['profiles']) for x in entries), 395)
        for entry in entries:
            bound = p.resolve(entry)
            self.assertEqual(bound['scheme_id'], entry['website_scheme'])
            self.assertEqual(len(bound['implementation']['sha256']), 64)

    def test_missing_stage_or_unregistered_main_implementation_rejected(self):
        entry = deepcopy(p.registry()[0])
        entry['profiles'] = entry['profiles'][:-1]
        with self.assertRaisesRegex(ValueError, 'complete declared stage route'): p.resolve(entry)
        entry = deepcopy(p.registry()[0]); entry['implementation'] = 'unregistered'
        with self.assertRaisesRegex(ValueError, 'Unknown implementation'): p.resolve(entry)

    def test_selection_and_changes_do_not_execute_old_code(self):
        selected = p.changed_jobs(only='dhkem-x25519@1')
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]['release'], '1')
        with self.assertRaisesRegex(ValueError, 'No approved'): p.changed_jobs(only='missing')
        with patch.object(p.subprocess, 'check_output', return_value='docs/WORKFLOW.md\n'):
            self.assertEqual(p.changed_jobs('a' * 40), [])
        with self.assertRaisesRegex(ValueError, 'Invalid comparison commit'): p.changed_jobs('--bad-ref')


if __name__ == '__main__': unittest.main()
