import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from crucible_schemes import catalogue as c
from crucible_schemes.research import audit_attack_run, public_transcript, sha

ROOT = Path(__file__).resolve().parents[1]
ATTACK = ROOT / 'schemes/hqc/attacks/weight-one-recovery-v1/attack.json'
RUN = ROOT / 'research/runs/hqc-weight-one-v1'


class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.run_dir = self.root / 'run'
        shutil.copytree(RUN, self.run_dir)
        self.attack_dir = self.root / 'attack'
        shutil.copytree(ATTACK.parent, self.attack_dir)
        self.attack = c.read(ATTACK)
        self.config = c.select(c.construction('hqc', self.attack['release']), configuration=self.attack['configuration'])

    def archive(self, run):
        (self.run_dir / 'run.json').write_text(json.dumps(run, indent=2))
        files = [{'path': p.relative_to(self.run_dir).as_posix(), 'sha256': sha(p)}
                 for p in sorted(self.run_dir.rglob('*')) if p.is_file() and p.name != 'archive.json']
        (self.run_dir / 'archive.json').write_text(json.dumps({'files': files}))

    def v2(self, count=5):
        run = c.read(self.run_dir / 'run.json')
        run.update(format='crucible-attack-run-v2', planned_attempts=count,
                   attack_files=copy.deepcopy(self.attack['files']), package='package',
                   runner_profile='serialized-native-honest-v1', environment='Test fixture only',
                   limitations='Repeated saved transcripts test validation, not fresh attack evidence.')
        # Names and counts are declared, not baked into the auditor.
        (self.run_dir / 'producer/reproduce_hqc_attack.py').rename(self.run_dir / 'producer/check.py')
        (self.run_dir / 'producer/public_game_worker.c').rename(self.run_dir / 'producer/public.c')
        run['producer_files'] = [{'path': 'producer/' + n, 'sha256': sha(self.run_dir / 'producer' / n)}
                                 for n in ['check.py', 'public.c']]
        run['attempts'] = [{**copy.deepcopy(run['attempts'][i % 3]), 'trial': i} for i in range(count)]
        for key in ['attack_sha256', 'checker_sha256', 'generator_source_sha256']:
            run.pop(key)
        self.archive(run)
        return run

    def check(self):
        return audit_attack_run(self.run_dir / 'run.json', self.attack_dir / 'attack.json', self.config)

    def test_legacy_archive_remains_valid_with_its_fixed_plan(self):
        self.assertEqual(self.check()['attempts'], 3)
        run = c.read(self.run_dir / 'run.json'); run['attempts'].pop(); self.archive(run)
        with self.assertRaisesRegex(ValueError, 'every planned'):
            self.check()

    def test_general_recipe_accepts_declared_names_and_non_three_trial_plan(self):
        self.v2()
        result = self.check()
        self.assertEqual(result['attempts'], 5)
        self.assertIn('not independently verified', result['verification'])

    def test_one_attempt_and_interrupted_run_are_not_forced_to_three(self):
        run = self.v2(1)
        self.assertEqual(self.check()['attempts'], 1)
        run['attempts'] = [{'trial': 0, 'status': 'not-run', 'reason': 'Interrupted before generation'}]
        self.archive(run)
        self.assertEqual(self.check()['attempts'], 1)

    def test_omitted_attempts_and_duplicate_indexes_fail(self):
        run = self.v2()
        run['attempts'].pop(); self.archive(run)
        with self.assertRaisesRegex(ValueError, 'every planned'):
            self.check()
        run['planned_attempts'] = len(run['attempts']); run['attempts'][1]['trial'] = 0; self.archive(run)
        with self.assertRaisesRegex(ValueError, 'every planned'):
            self.check()

    def test_source_changes_and_undeclared_dependencies_fail(self):
        self.v2()
        (self.attack_dir / 'solve.py').write_text('changed source')
        with self.assertRaisesRegex(ValueError, 'Changed'):
            self.check()

    def test_changed_frozen_public_input_fails_even_if_archive_is_rehashed(self):
        run = self.v2()
        (self.run_dir / 'public-0.json').write_text('{}')
        self.archive(run)
        with self.assertRaisesRegex(ValueError, 'Public input changed'):
            self.check()

    def test_scope_substitution_fails(self):
        run = self.v2(); run['release'] = 'another-release'; self.archive(run)
        with self.assertRaisesRegex(ValueError, 'different target'):
            self.check()

    def test_producer_and_package_must_be_in_retained_inventory(self):
        run = self.v2()
        archive = c.read(self.run_dir / 'archive.json')
        archive['files'] = [f for f in archive['files'] if f['path'] != 'producer/check.py']
        (self.run_dir / 'archive.json').write_text(json.dumps(archive))
        with self.assertRaisesRegex(ValueError, 'producers'):
            self.check()
        self.archive(run)
        archive = c.read(self.run_dir / 'archive.json')
        archive['files'] = [f for f in archive['files'] if f['path'] != 'package/specification.txt']
        (self.run_dir / 'archive.json').write_text(json.dumps(archive))
        with self.assertRaisesRegex(ValueError, 'Package file'):
            self.check()

    def test_unknown_format_and_escaping_package_fail(self):
        run = self.v2(); run['format'] = 'future'; self.archive(run)
        with self.assertRaisesRegex(ValueError, 'Unknown attack'):
            self.check()
        run['format'] = 'crucible-attack-run-v2'; run['package'] = '../other'; self.archive(run)
        with self.assertRaises(ValueError):
            self.check()

    def test_public_scope_validation_also_covers_other_families(self):
        # These are shape-validation fixtures, not honest generated challenges.
        for scheme in ['teaching-dh-kem', 'sntrup', 'rsa-kem']:
            definition = c.construction(scheme); config = definition['configurations'][0]
            attack = {'scheme': scheme, 'release': definition['release']}
            public = {'scheme_id': scheme, 'version': definition['release'], 'configuration': config['id'],
                      'profile_id': config['alias'], 'parameters': config['parameters'],
                      'public_key': '00' * config['sizes']['public_key'], 'ciphertext': '00' * config['sizes']['ciphertext']}
            public_transcript(public, attack, config)
            # A valid configuration need not appear on a named stage route.
            unnamed = {k: v for k, v in config.items() if k != 'alias'}
            public_transcript({**public, 'profile_id': config['id']}, attack, unnamed)
            public['profile_id'] = 'different-profile'
            with self.assertRaisesRegex(ValueError, 'scope'):
                public_transcript(public, attack, config)


if __name__ == '__main__':
    unittest.main()
