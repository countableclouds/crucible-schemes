#!/usr/bin/env python3
"""Build a source-bound product-design model; does not publish scientific claims."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'evaluation')]
from crucible_schemes import catalogue as c
from crucible_security import assurance

DESIGN = ROOT / 'research/assumptions-model/experience.json'
TEMPLATE = ROOT / 'research/assumptions-model/template.html'
OUTPUT = ROOT / 'reports/assumptions-model/three-use-cases.html'


def assemble():
    design = c.read(DESIGN)
    if design['format'] != 'crucible-assumptions-experience-design-v1':
        raise ValueError('Unknown design format')
    bundle = c.read(c.local_file(ROOT, design['source']['bundle']))
    if c.digest(bundle) != design['source']['bundle_sha256']:
        raise ValueError('Design source bundle changed')
    checked = assurance.validate(bundle, ROOT)
    note_index = c.read(ROOT / 'research/justifications/index.json')
    identifiers = set()
    for case in design['cases']:
        if case['id'] in identifiers:
            raise ValueError('Repeated reading case')
        identifiers.add(case['id'])
        record = checked['claims'][case['record']['id']]
        if assurance.ref(record) != case['record'] or record['kind'] != case['expected_kind']:
            raise ValueError('Changed or misclassified source record')
        case['technical_record'] = record
        case['premises'] = [dict(checked['assumptions'][ref['id']]) for ref in record['requires']['assumptions']]
        for premise in case['premises']:
            premise['reading'] = design['premise_readings'][premise['id']]
            premise['direct_uses_in_source'] = sum(
                any(ref['id'] == premise['id'] for ref in row['requires']['assumptions'])
                for row in bundle['claims'])
        note = next(n for n in note_index['notes'] if n['about'] == case['record'])
        path = c.local_file(ROOT, note['body']['path'])
        if hashlib.sha256(path.read_bytes()).hexdigest() != note['body']['sha256']:
            raise ValueError('Changed explanatory note')
        case['source_note'] = {'title': note['title'], **note['body']}
    return design


def build():
    data = json.dumps(assemble(), ensure_ascii=False, separators=(',', ':'))
    data = data.replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')
    template = TEMPLATE.read_text()
    if template.count('/*__ASSUMPTIONS_MODEL__*/') != 1:
        raise ValueError('Missing or repeated data slot')
    return template.replace('/*__ASSUMPTIONS_MODEL__*/', data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    html = build()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text() != html:
            raise ValueError('Rebuild the assumptions model')
        print('Design data, source bindings and generated reading model are consistent')
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(html)
        print(OUTPUT)


if __name__ == '__main__':
    main()
