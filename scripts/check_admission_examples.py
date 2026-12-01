"""Local reference exercise of five published anchors and eight research endpoints.

Rebuilds the native harness/adapters from this checkout. Reuses hash-checked
static libraries from an explicitly supplied previous build; it does not claim
to rebuild those libraries or verify their historical KATs anew. Never downloads
or executes library builder recipes. No website/database/admission mutations.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crucible_schemes import catalogue as c, feasibility


ANCHORS = (
    ('ml-kem', 'fips203-oqs016-v1', 'ML-KEM-512'),
    ('frodokem', 'salted-oqs016-v1', 'FrodoKEM-640-SHAKE'),
    ('hqc', '20250822-oqs016-v1', 'HQC-1'),
    ('classic-mceliece', '20221023-oqs016-v1', 'Classic-McEliece-348864'),
    ('sntrup', '1', 'sntrup-v1-761'),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archived-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--trials', type=int, default=3)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    oldroot = args.archived_root.resolve()
    selected = []
    for scheme, release, label in ANCHORS:
        definition = c.construction(scheme, release)
        config = next(x for x in definition['configurations']
                      if x['parameters'].get('parameter_set') == label or x.get('alias') == label)
        selected.append((definition, config, 'published-reference'))
    for package in c.read(c.ROOT/'catalogue.json')['packages']:
        definition = c.construction(package['id'])
        route = c.read(c.ROOT/f"schemes/{definition['scheme']}/constructions/{definition['release']}/stages.json")
        config = c.select(definition, configuration=route['stages'][-1]['configuration'])
        selected.append((definition, config, 'research-route-endpoint'))
    result = {'format':'crucible-admission-examples-v1', 'results':[],
              'plan':[{'scheme':d['scheme'], 'release':d['release'], 'definition_sha256':c.digest(d),
                       'configuration':config['id'], 'role':role} for d,config,role in selected],
              'scope':'Fresh locally capped workers and freshly linked adapters; reused pinned libraries; no security or admission decision'}
    def save():
        (args.output/'summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    save()
    for index, (definition, config, role) in enumerate(selected):
        name = f"{index+1:02d}-{definition['scheme']}-{role}"
        item = {'case':name, 'configuration':config['id'], 'status':'started'}
        result['results'].append(item)
        save()
        try:
            oldbuild = oldroot/'.local/resource-matrix-v2'/config['id']/'build/build.json'
            previous = c.read(oldbuild, limit=16_000_000)
            deps = previous['dependency_evidence']
            if len(deps) > 1:
                raise ValueError('Explicitly resolve multiple dependency records')
            dependency = None
            if deps:
                original = deps[0]['record']
                dep = copy.deepcopy(original)
                def relocated(value):
                    path = Path(value)
                    oldprefix = Path('/tmp/crucible-schemes')
                    return str(oldroot/path.relative_to(oldprefix)) if path.is_relative_to(oldprefix) else str(path)
                for field in ('include','library'):
                    if field in dep:
                        dep[field] = relocated(dep[field])
                for field in ('includes','libraries'):
                    if field in dep:
                        dep[field] = [relocated(x) for x in dep[field]]
                missing_unused = []
                # Old /tmp or /var/tmp caches may have lost unused search
                # directories. Do not invent headers or ignore a used input:
                # remove a missing search directory only if the archived
                # compiler dependency inventory contains nothing beneath it.
                compiled = [Path(relocated(x)) for x in previous['compiler_dependencies']]
                include_paths = dep.get('includes',[dep.get('include')])
                kept = []
                for entry in include_paths:
                    p = Path(entry)
                    if p.is_dir():
                        kept.append(entry)
                    elif any(x.is_relative_to(p) for x in compiled):
                        raise ValueError('A used archived header directory is missing')
                    else:
                        missing_unused.append(entry)
                dep['includes'] = kept
                # Every selected library must match the original compiled build.
                for library in previous['libraries']:
                    actual = Path(relocated(library['path']))
                    if hashlib.sha256(actual.read_bytes()).hexdigest() != library['sha256']:
                        raise ValueError('Archived static-library bytes changed')
                dep['relocation'] = {'original_record_sha256':c.digest(original),
                    'original_file_sha256':deps[0]['file_sha256'],
                    'archived_build_sha256':hashlib.sha256(oldbuild.read_bytes()).hexdigest(),
                    'removed_missing_unused_include_paths':missing_unused,
                    'scope':'Paths relocated only; original build commands and sources retained, libraries not rebuilt'}
                dependency = args.output/(name+'-dependency.json')
                dependency.write_text(json.dumps(dep,indent=2,sort_keys=True)+'\n')
            receipt = feasibility.evaluate(definition, config, args.output/name,
                dependency=dependency, trials=args.trials)
            item.update(status=receipt['status'], receipt=name+'/feasibility.json')
        except Exception as error:
            item.update(status='incomplete', error_type=type(error).__name__)
            print(name + ': incomplete (' + type(error).__name__ + ')', flush=True)
        else:
            print(name + ': ' + item['status'], flush=True)
        save()
    if not all(r['status']=='observed-pass' for r in result['results']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
