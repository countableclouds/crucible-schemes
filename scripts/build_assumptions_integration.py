#!/usr/bin/env python3
"""Local website-context prototype from pinned research and measured resources."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c
from crucible_security import research_formula as f

SOURCE = ROOT / 'research/assumptions-integration'
OUTPUT = ROOT / 'reports/assumptions-integration'
TIME_PROFILE = 'cfd590cdbeb351ee3f0b85093d9dee156b4b71202ad18a7eff94c66ade544d8b'
MEMORY_PROFILE = '421032b9b79a97eb201a0570364f2bbe658876051d6b8ff6d488f447d01c7776'
SCHEMES = [('mlkem', 'ml-kem', 'compressed-research-v4', 'ML-KEM research stages', 'A reduced module-lattice construction for investigating parameter choices.'),
           ('hqc', 'hqc', 'modeled-research-v3', 'HQC research stages', 'A code-based research construction with explicitly conditional correctness bounds.'),
           ('rsa', 'rsa-kem', '4', 'RSA-KEM research stages', 'A teaching construction with certified prime factors and a framed key derivation function.')]


def assemble():
    bundle_path = ROOT / 'reports/assumptions-draft/bundle.json'
    bundle = c.read(bundle_path)
    checked = f.validate(bundle)
    summary = c.read(ROOT / 'reports/assumptions-draft/summary.json')
    manifest = c.read(ROOT / 'reports/assumptions-draft/manifest.json')
    if c.digest(bundle) != manifest['bundle_sha256']:
        raise ValueError('Changed assumptions export')
    resources_path = ROOT / 'reports/resources.json'
    resource_manifest = c.read(ROOT / 'reports/manifest.json')
    if hashlib.sha256(resources_path.read_bytes()).hexdigest() != resource_manifest['sha256']:
        raise ValueError('Changed measured-resource export')
    resources = c.read(resources_path, limit=64_000_000)
    by_cfg = {r['configuration']: r for r in resources['configurations']}
    protocols = {}; schemes = []
    for key, family, release, title, intro in SCHEMES:
        definition = c.construction(family, release)
        configs = {r['id']: r for r in definition['configurations']}
        stages = c.read(ROOT / 'schemes' / family / 'constructions' / release / 'stages.json')['stages']
        rows = []
        for i, stage in enumerate(stages):
            cfg = configs[stage['configuration']]; resource = by_cfg[cfg['id']]
            from crucible_security import model
            protocol = model.protocol_identity(definition, cfg)
            protocols[protocol] = {'scheme': key, 'stage': i + 1, 'configuration': cfg['id']}
            native = [r for r in resource['native_evidence'] if r['comparison_profile'] == TIME_PROFILE]
            memory = [r for r in resource['memory_evidence'] if r['comparison_profile'] == MEMORY_PROFILE]
            if len(native) != 1 or len(memory) != 1:
                raise ValueError('Preview requires one matching timing and RAM receipt')
            times = {}; ram = {}
            for op in ('keygen', 'encapsulate', 'decapsulate'):
                timing = native[0]['computation'][op]
                times[op] = {'median_us': timing['duration_ns']['median']/1000 if timing['complete'] else None,
                             'samples': timing['duration_ns']['n']}
                measured = memory[0]['operations'][op]
                ram[op] = measured['max_observed_bytes'] if measured['measured'] == measured['planned'] else None
            rows.append({'stage': i+1, 'label': stage['label'], 'configuration': cfg['id'], 'protocol': protocol,
                         'parameters': cfg['parameters'], 'sizes': resource['sizes_bytes'], 'communication': resource['communication'],
                         'times': times, 'ram': ram, 'timing_receipt': native[0]['record'], 'memory_receipt': memory[0]['record']})
        schemes.append({'id': key, 'family': family, 'release': release, 'title': title, 'intro': intro, 'stages': rows})

    readings = {r['about']['id']: r for r in bundle['readings']}
    route_rows = f.project(bundle, accepted=[c.digest(s) for s in bundle['statements'] if s['value']['kind'] == 'hypothesis'])['routes']
    routes = {r['argument']['id']: r for r in route_rows}
    records = {}
    for s in bundle['statements']:
        if not set(s['scope']['protocols']) & protocols.keys():
            continue
        kind = s['value']['kind']
        where = [protocols[p] for p in s['scope']['protocols'] if p in protocols]
        stage = where[0]['stage']; key = where[0]['scheme']
        titles = {'kem-attack': f'Key-support attack at stage {stage}',
                  'correctness': f'Honest agreement at stage {stage}',
                  'security-template': f'RSA security argument at stage {stage}',
                  'security-reduction': f'From a KEM distinguisher to RSA inversion · stage {stage}',
                  'open-hypothesis': f'RSA inversion hardness · stage {stage}',
                  'lemma': 'RSA is a permutation on every residue',
                  'hypothesis': 'A conditional premise'}
        if s['id'] == 'hqc-finite-xof-transfer-v1': titles[kind] = 'Concrete expansion does not increase honest failures'
        if s['id'] == 'hqc-correlated-noise-domination-v1': titles[kind] = 'The model bounds the correlated decoding tail'
        value = {k: v for k, v in s['value'].items() if k not in ('bound', 'target', 'experiment')}
        if kind == 'kem-attack':
            bound = s['value']['bound']
            value['game_win_lower_bound'] = bound['success']['probability_lower_bound']
            value['attack_argument'] = bound['derivation']['source_record']['proof']
        record = {'id': s['id'], 'ref': f.ref(s), 'kind': kind, 'title': titles[kind], 'assertion': s['assertion'],
                  'quantifiers': s['quantifiers'], 'scope': s['scope'], 'where': where, 'value': value,
                  'computed': checked['computed'][s['id']], 'reading': readings.get(s['id']), 'routes': [], 'used_by': []}
        for a in bundle['arguments']:
            if a['conclusion'] != f.ref(s): continue
            row = routes[a['id']]
            record['routes'].append({'id': a['id'], 'ref': f.ref(a), 'premises': a['premises'], 'assumed': row['assumed'],
                                     'unfilled': row['unfilled'], 'blocked': row['blocked'], 'reasoning': a['reasoning'],
                                     'application': a['application']})
        records[s['id']] = record
    for record in records.values():
        for other in records.values():
            if record['id'] == other['id']: continue
            if any(record['id'] in checked['closure'][r['id']][2] for r in other['routes']):
                record['used_by'].append(other['id'])
    for scheme in schemes:
        for row in scheme['stages']:
            related = [r for r in records.values() if r['scope']['protocols'] == [row['protocol']]]
            row['attack'] = next((r['id'] for r in related if r['kind'] == 'kem-attack'), None)
            row['correctness'] = next((r['id'] for r in related if r['kind'] == 'correctness'), None)
            row['security'] = next((r['id'] for r in related if r['kind'] == 'security-template'), None)

    note_specs = [('support', 'Why enumerating derived keys gives an attack bound', 'research/justifications/key-support-v1.txt', summary['examples']['attack']['id']),
                  ('hqc', 'What the HQC correctness calculation does—and does not—establish', 'research/justifications/hqc-agreement-v1.txt', summary['examples']['hqc']['id']),
                  ('rsa', 'RSA agreement and an explicitly idealized security reduction', 'research/assumptions-draft/rsa-argument.txt', summary['examples']['security']['id'])]
    notes = []
    for key, title, path, about in note_specs:
        body = (ROOT/path).read_text()
        notes.append({'id': key, 'title': title, 'about': records[about]['ref'], 'path': path, 'body': body,
                      'sha256': hashlib.sha256(body.encode()).hexdigest(), 'status': 'Repository draft · independent review pending'})
    return {'format': 'crucible-website-evidence-preview-v1', 'schemes': schemes, 'records': records, 'notes': notes,
            'definitions': {d['id']: d for d in bundle['definitions']}, 'examples': summary['examples'],
            'source': {'bundle_sha256': c.digest(bundle), 'resources_sha256': resource_manifest['sha256'],
                       'timing_profile': TIME_PROFILE, 'memory_profile': MEMORY_PROFILE,
                       'website': c.read(SOURCE/'site-source.json')},
            'scope': 'Local interaction prototype. No API calls, publication, authentication or review writes. Only draft research examples are included.'}


def outputs():
    for asset in c.read(SOURCE/'site-source.json')['files']:
        if hashlib.sha256((SOURCE/asset['copy']).read_bytes()).hexdigest() != asset['sha256']:
            raise ValueError('Copied website asset no longer matches its provenance')
    data = json.dumps(assemble(), ensure_ascii=False, separators=(',', ':')).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    result = {'data.js': ('window.CRUCIBLE_PREVIEW_DATA = ' + data + ';\n').encode()}
    for name in ('index.html', 'integration.css', 'app.js', 'model.js', 'site-styles.css', 'site-notebook.css', 'crucible-logo.png'):
        result[name] = (SOURCE/name).read_bytes()
    manifest = {'format': 'crucible-website-evidence-preview-export-v1', 'producer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                'outputs': [{'path': name, 'sha256': hashlib.sha256(body).hexdigest()} for name, body in sorted(result.items())]}
    result['manifest.json'] = (json.dumps(manifest, indent=2) + '\n').encode()
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--check', action='store_true'); args = parser.parse_args()
    result = outputs()
    if args.check:
        for name, data in result.items():
            if not (OUTPUT/name).is_file() or (OUTPUT/name).read_bytes() != data: raise ValueError('Rebuild website preview: ' + name)
        print('Website preview and source-bound data are consistent')
    else:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        for name, data in result.items(): (OUTPUT/name).write_bytes(data)
        print(OUTPUT/'index.html')
