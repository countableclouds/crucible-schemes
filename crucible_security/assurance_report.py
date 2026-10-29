"""Reproducible conditional-evidence export; existing resource receipts unchanged.

Run: python3 -m crucible_security.assurance_report --output reports/assurance
"""
import argparse
import hashlib
import json
from pathlib import Path
from crucible_schemes import catalogue as c
from . import assurance, cat, correctness, keyspace, model, report


def wrap_attack(record):
    source = record['derivation']['source_record'] if record.get('derivation') else record
    return {'id': 'attack-' + record['id'], 'kind': 'attack-bound', 'target': record['target'],
            'statement': source['label'] + '. ' + source['statement'], 'requires': {'assumptions': [], 'claims': []},
            'derivation': {'kind': 'supplied-argument', 'argument': record['proof'], 'artifacts': record['artifacts']},
            'payload': {'bound': record}}


def build_bundle(root=c.ROOT):
    previous = report.project(root)
    claims = [wrap_attack(row['record']) for row in previous['records']]
    assumptions = []
    coverage = []
    for family in c.read(root/'catalogue.json')['packages']:
        for release in c.family(family['id'], root)['constructions']:
            d = c.construction(family['id'], release['id'], root)
            premises = correctness.hqc_assumptions(d, root) if (d['scheme'], d['release']) == ('hqc', 'modeled-research-v3') else []
            assumptions.extend(premises)
            for cfg in d['configurations']:
                row = correctness.instantiate(d, cfg, premises, root)
                if row: claims.append(row)
                if (d['scheme'], d['release']) == keyspace.IDENTITY:
                    claims.append(wrap_attack(keyspace.instantiate(d, cfg, root)))
                coverage.append({'target': cat.target(d, cfg, root), 'label': cfg.get('alias', cfg['id']),
                    'correctness_claim': None if row is None else row['id'],
                    'correctness_gap': None if row else 'No newly instantiated quantitative correctness argument in this adapter; preserve the existing proposal claim separately.'})
    native = cat.project(root)
    protocols = sorted({row['record']['target']['protocol_sha256'] for row in native['records']})
    cat_premises = []
    for a in cat.ASSUMPTIONS:
        entry = {'id': a['id'], 'role': 'attack-cost' if a['id'] == 'cat-cost-formula' else 'attack-success',
                 'statement': a['statement'], 'scope': {'protocols': protocols, 'experiment': c.digest(cat.MODEL)},
                 'informativeness': 'model-transfer',
                 'challenge': a['scope'] + ' Supply an exact proof, a counterexample, or a scoped statistical test; a successful toy run is not a universal guarantee.'}
        cat_premises.append(entry)
    assumptions.extend(cat_premises)
    for entry in native['records']:
        r = entry['record']
        claims.append({'id': 'native-' + r['id'], 'kind': 'native-attack-prediction', 'target': r['target'],
            'statement': 'Pinned CAT predictor output. Even accepting every listed premise does not supply the missing numerical conversion into the common full-KEM experiment.',
            'requires': {'assumptions': [assurance.ref(a) for a in cat_premises], 'claims': []},
            'derivation': {'kind': 'external-prediction', 'argument': model.file_pin('docs/EVIDENCE-ARCHITECTURE.txt', root),
                          'artifacts': [model.file_pin('crucible_security/cat.py', root), model.file_pin('research/runs/cat-v1/results.json', root)]},
            'payload': {'native': r}})
    # A deliberately tautological example: representable and challengeable,
    # never a substitute for a reduction or a numeric security lower bound.
    d = c.construction('ml-kem', 'fips203-oqs016-v1', root); cfg = d['configurations'][0]
    t = cat.target(d, cfg, root)
    a = {'id': 'example-full-kem-hardness-restatement-v1', 'role': 'scheme-security',
         'statement': 'Illustrative hypothesis only: every classical adversary in the pinned single-target IND-CCA game using at most 2^128 RAM-gate equivalents has game-win probability below 3/4 for this exact protocol. No proof or reduction is supplied.',
         'scope': {'protocols': [t['protocol_sha256']], 'experiment': model.MODEL_SHA256},
         'informativeness': 'restatement',
         'challenge': 'Provide a complete attack meeting 3/4 win within the stated budget, or replace this restatement with simpler assumptions and an explicit reduction. This example is not an endorsed assessment.'}
    assumptions.append(a)
    claims.append({'id': 'example-security-thesis-v1', 'kind': 'qualitative-claim', 'target': t,
        'statement': 'Illustrative security-thesis record; accepting the restated goal supplies no independent evidence and adds no point to a graph.',
        'requires': {'assumptions': [assurance.ref(a)], 'claims': []},
        'derivation': {'kind': 'restatement', 'argument': model.file_pin('docs/CONDITIONAL-ASSURANCE.txt', root),
                      'artifacts': [model.file_pin('crucible_security/assurance.py', root)]},
        'payload': {'numeric_graph_eligible': False, 'example_only': True}})
    return {'format': assurance.FORMAT, 'assumptions': assumptions, 'claims': claims}, coverage


def save(output, root=c.ROOT):
    from .assurance_dashboard import render
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    bundle, coverage = build_bundle(root)
    reviews = c.read(root/'security/assurance-reviews.json')
    baseline = assurance.project(bundle, reviews=reviews, root=root)
    conditional = assurance.project(bundle, accepted=[c.digest(a) for a in bundle['assumptions']], reviews=reviews, root=root)
    witness = correctness.parity_counterexample()
    count = lambda kind: sum(r['kind'] == kind for r in bundle['claims'])
    summary = {'configurations': len(coverage), 'assumptions': len(bundle['assumptions']),
        'attack_records': count('attack-bound'), 'correctness_records': count('correctness-bound'),
        'native_predictions': count('native-attack-prediction'),
        'new_qualifying_lattice_attack_bounds': sum(r['id'].startswith('attack-ram-key-support-') and r['numeric_graph_eligible'] for r in baseline['claims']),
        'no_extra_premises_points': len(assurance.envelope(baseline)),
        'all_premises_selected_points': len(assurance.envelope(conditional)),
        'review_status': 'Supplied arguments only; see the independently maintained review registry.'}
    files = {'bundle.json': bundle, 'projection-default.json': baseline, 'projection-conditional.json': conditional,
             'coverage.json': coverage, 'parity-witness.json': witness, 'summary.json': summary}
    for name, value in files.items():
        (output/name).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    (output/'dashboard.html').write_text(render(bundle, conditional, coverage, witness))
    (output/'annex-mlkem-research.json').write_text(json.dumps(assurance.proposal_annex(bundle, 'ml-kem', 'compressed-research-v4', root), indent=2, sort_keys=True) + '\n')
    names = sorted([*files, 'dashboard.html', 'annex-mlkem-research.json'])
    manifest = {'format': 'crucible-assurance-export-v1', 'bundle_sha256': c.digest(bundle),
                'files': [{'path': name, 'sha256': hashlib.sha256((output/name).read_bytes()).hexdigest()} for name in names],
                'producer': [model.file_pin(path, root) for path in (
                    'crucible_security/assurance.py', 'crucible_security/assurance_report.py',
                    'crucible_security/assurance_dashboard.py', 'crucible_security/correctness.py',
                    'crucible_security/keyspace.py', 'crucible_security/sponge.py',
                    'crucible_security/model.py', 'crucible_security/report.py',
                    'docs/CONDITIONAL-ASSURANCE.txt', 'security/assurance-reviews.json')]}
    (output/'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=c.ROOT/'reports/assurance')
    args = parser.parse_args()
    print(json.dumps(save(args.output), indent=2))
