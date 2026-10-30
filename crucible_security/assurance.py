"""Content-addressed conditional evidence. Checks structure, not mathematics.

No estimator, proof assistant, submitted script or reviewer flag is executed.
The trusted review registry and the reader's accepted premises are separate
inputs. A pending derivation can be explored but cannot become reviewed merely
because an author labels it a proof or a calculator returns a number.
"""
from crucible_schemes import catalogue as c
from . import model

FORMAT = 'crucible-assurance-bundle-v1'
HONEST = {
    'id': 'fresh-honest-kem-agreement-v1',
    'experiment': 'Fresh honest Setup, KeyGen and Encaps under the exact pinned protocol, then one Decaps of that ciphertext.',
    'quantifiers': 'Average over all declared honest randomness, including setup and keys; not a per-key or adversarial-ciphertext bound.',
    'event': 'Decaps rejects, fails to return a key, or returns a key unequal to the Encaps key.',
    'conditioning': 'Condition only on successful Setup, KeyGen and Encaps; never retry because Decaps fails or disagrees.',
    'abort': 'Setup/KeyGen/Encaps abort probability is a separate upper bound, or explicitly unknown.',
    'implementation': 'Mathematical protocol only. Functional refinement of a particular executable is separate evidence.'}
KINDS = {'attack-bound', 'correctness-bound', 'native-attack-prediction', 'qualitative-claim'}


def ref(node):
    return {'id': node['id'], 'sha256': c.digest(node)}


def _text(value, limit=8000):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        raise ValueError('A bounded nonempty statement is required')


def _refs(items):
    if not isinstance(items, list) or len(items) > 128:
        raise ValueError('Too many dependency references')
    seen = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {'id', 'sha256'}:
            raise ValueError('Dependency requires an ID and a content hash')
        c.slug(item['id'])
        if not isinstance(item['sha256'], str) or not model.HASH.fullmatch(item['sha256']) or item['id'] in seen:
            raise ValueError('Invalid or duplicate dependency reference')
        seen.add(item['id'])


def target_check(t, root=c.ROOT):
    if not isinstance(t, dict) or set(t) != {'scheme', 'release', 'configuration', 'parameters', 'specification_sha256', 'protocol_sha256'}:
        raise ValueError('Exact protocol target required')
    d = c.construction(t['scheme'], t['release'], root)
    cfg = c.select(d, parameters=t['parameters'])
    if cfg['id'] != t['configuration'] or d['specification_sha256'] != t['specification_sha256'] or model.protocol_identity(d, cfg, root) != t['protocol_sha256']:
        raise ValueError('Changed claim target')


def validate(bundle, root=c.ROOT):
    if not isinstance(bundle, dict) or set(bundle) != {'format', 'assumptions', 'claims'} or bundle['format'] != FORMAT:
        raise ValueError('Unknown conditional evidence bundle')
    nodes = {}
    for key in ('assumptions', 'claims'):
        if not isinstance(bundle[key], list) or len(bundle[key]) > 2000:
            raise ValueError('Evidence inventory limit')
        for node in bundle[key]:
            if not isinstance(node, dict): raise ValueError('Invalid evidence node')
            c.slug(node.get('id'))
            if node['id'] in nodes: raise ValueError('Duplicate evidence ID')
            nodes[node['id']] = node
    assumptions = {x['id']: x for x in bundle['assumptions']}
    claims = {x['id']: x for x in bundle['claims']}
    for a in assumptions.values():
        if set(a) != {'id', 'role', 'statement', 'scope', 'informativeness', 'challenge'}:
            raise ValueError('Invalid assumption fields')
        if a['role'] not in {'scheme-security', 'scheme-correctness', 'attack-success', 'attack-cost', 'distribution-transfer'}:
            raise ValueError('Unknown assumption role')
        if a['informativeness'] not in {'structural', 'model-transfer', 'restatement'}:
            raise ValueError('Label a tautological restatement explicitly')
        _text(a['statement']); _text(a['challenge'])
        if not isinstance(a['scope'], dict) or set(a['scope']) != {'protocols', 'experiment'}:
            raise ValueError('Assumption scope required')
        ps = a['scope']['protocols']
        if not isinstance(ps, list) or not 1 <= len(ps) <= 1000 or len(set(ps)) != len(ps) or any(not isinstance(s, str) or not model.HASH.fullmatch(s) for s in ps):
            raise ValueError('Assumption must name exact protocol identities')
        _text(a['scope']['experiment'])
    computed = {}
    for r in claims.values():
        if set(r) != {'id', 'kind', 'target', 'statement', 'requires', 'derivation', 'payload'} or r['kind'] not in KINDS:
            raise ValueError('Invalid conditional claim')
        target_check(r['target'], root); _text(r['statement'])
        needs = r['requires']
        if not isinstance(needs, dict) or set(needs) != {'assumptions', 'claims'}:
            raise ValueError('Explicit premise and claim dependencies required')
        for key, inventory in (('assumptions', assumptions), ('claims', claims)):
            _refs(needs[key])
            for dep in needs[key]:
                if dep['id'] not in inventory or ref(inventory[dep['id']]) != dep:
                    raise ValueError('Missing or changed evidence dependency')
                if key == 'assumptions' and r['target']['protocol_sha256'] not in inventory[dep['id']]['scope']['protocols']:
                    raise ValueError('Assumption is scoped to another protocol')
        d = r['derivation']
        if not isinstance(d, dict) or set(d) != {'kind', 'argument', 'artifacts'} or d['kind'] not in {'supplied-argument', 'exact-calculation', 'external-prediction', 'restatement'}:
            raise ValueError('Derivation provenance required')
        model.check_pin(d['argument'], root)
        if not isinstance(d['artifacts'], list) or not 1 <= len(d['artifacts']) <= 64:
            raise ValueError('Bounded artifact inventory required')
        for pin in d['artifacts']: model.check_pin(pin, root)
        p = r['payload']
        if r['kind'] == 'attack-bound':
            if not isinstance(p, dict) or set(p) != {'bound'} or p['bound']['target'] != r['target']:
                raise ValueError('Attack record target mismatch')
            result = model.validate(p['bound'], root)
            expected = {x['id']: x['statement'] for x in p['bound']['dependencies'] if x['status'] == 'unproved'}
            supplied = {x['id']: assumptions[x['id']]['statement'] for x in needs['assumptions']}
            if expected != supplied:
                raise ValueError('Every unproved attack premise must be preserved verbatim')
            computed[r['id']] = result
        elif r['kind'] == 'correctness-bound':
            if not isinstance(p, dict) or set(p) != {'experiment', 'experiment_sha256', 'failure_upper_bound', 'honest_abort_upper_bound', 'details'}:
                raise ValueError('Complete correctness semantics required')
            experiment = p['experiment']
            if not isinstance(experiment, dict) or set(experiment) != set(HONEST):
                raise ValueError('Explicit correctness experiment and quantifiers required')
            for v in experiment.values(): _text(v)
            if p['experiment_sha256'] != c.digest(experiment):
                raise ValueError('Correctness experiment hash mismatch')
            delta = model.probability(p['failure_upper_bound'])
            if p['honest_abort_upper_bound'] is not None: model.probability(p['honest_abort_upper_bound'])
            if not isinstance(p['details'], dict) or len(c.canonical(p['details'])) > 20000:
                raise ValueError('Invalid calculator details')
            computed[r['id']] = {'failure_upper_bound': model.rational(delta), 'experiment_sha256': c.digest(experiment)}
        else:
            if not isinstance(p, dict) or len(c.canonical(p)) > 50000:
                raise ValueError('Invalid non-comparable evidence payload')
            computed[r['id']] = {'numeric_graph_eligible': False}

    closure, visiting = {}, set()
    def walk(identifier, depth=0):
        if identifier in visiting or depth > 64: raise ValueError('Circular or overdeep argument dependencies')
        if identifier in closure: return closure[identifier]
        visiting.add(identifier)
        row = claims[identifier]
        aa = {x['id'] for x in row['requires']['assumptions']}
        cc = {identifier}
        for dep in row['requires']['claims']:
            a, b = walk(dep['id'], depth+1); aa.update(a); cc.update(b)
        visiting.remove(identifier)
        closure[identifier] = (aa, cc)
        return aa, cc
    for identifier in claims: walk(identifier)
    return {'nodes': nodes, 'assumptions': assumptions, 'claims': claims, 'closure': closure, 'computed': computed}


def project(bundle, *, accepted=(), reviews=None, reviewed_only=False, root=c.ROOT):
    checked = validate(bundle, root)
    accepted = set(accepted)
    known = {c.digest(a) for a in bundle['assumptions']}
    if not accepted <= known: raise ValueError('Acceptance policy references changed or unknown premises')
    if reviews is None: reviews = {'format': 'crucible-assurance-reviews-v1', 'reviews': []}
    if not isinstance(reviews, dict) or set(reviews) != {'format', 'reviews'} or reviews['format'] != 'crucible-assurance-reviews-v1' or not isinstance(reviews['reviews'], list):
        raise ValueError('Invalid trusted review registry')
    decisions, seen_reviews = {}, set()
    hashes = {c.digest(node) for node in checked['nodes'].values()}
    for row in reviews['reviews']:
        if not isinstance(row, dict) or set(row) != {'sha256', 'decision', 'reviewer', 'reference'} or row['decision'] not in {'accepted', 'disputed', 'refuted', 'withdrawn'}:
            raise ValueError('Invalid review decision')
        if not isinstance(row['sha256'], str) or not model.HASH.fullmatch(row['sha256']) or row['sha256'] in seen_reviews:
            raise ValueError('Invalid or duplicate reviewed hash')
        seen_reviews.add(row['sha256'])
        _text(row['reviewer']); _text(row['reference'])
        # A review of an old version never transfers to its edited replacement.
        if row['sha256'] in hashes: decisions[row['sha256']] = row['decision']
    rows = []
    for claim in bundle['claims']:
        aa, cc = checked['closure'][claim['id']]
        dependencies = [checked['nodes'][i] for i in sorted(aa | cc)]
        statuses = {n['id']: decisions.get(c.digest(n), 'pending') for n in dependencies}
        blocked = [i for i, s in statuses.items() if s in {'refuted', 'withdrawn'}]
        missing = [i for i in sorted(aa) if c.digest(checked['assumptions'][i]) not in accepted]
        pending = [i for i in sorted(cc) if statuses[i] != 'accepted']
        numeric = claim['kind'] == 'correctness-bound' or (claim['kind'] == 'attack-bound' and checked['computed'][claim['id']]['meets_success_target'])
        rows.append({'id': claim['id'], 'sha256': c.digest(claim), 'kind': claim['kind'],
                     'target': claim['target'], 'computed': checked['computed'][claim['id']],
                     'premises': [ref(checked['assumptions'][i]) for i in sorted(aa)],
                     'claim_dependencies': [ref(checked['claims'][i]) for i in sorted(cc - {claim['id']})],
                     'review': decisions.get(c.digest(claim), 'pending'),
                     'blocked_by': blocked, 'unaccepted_premises': missing, 'unreviewed_derivations': pending,
                     'disputed_dependencies': [i for i, s in statuses.items() if s == 'disputed'],
                     'numeric_graph_eligible': numeric and not blocked and not missing and (not reviewed_only or not pending)})
    return {'format': 'crucible-assurance-projection-v1', 'bundle_sha256': c.digest(bundle),
            'accepted_premises': sorted(accepted), 'reviewed_only': reviewed_only, 'claims': rows,
            'validation': 'Exact identities, premise closure, artifact hashes and arithmetic; no automatic proof or assumption verification.'}


def envelope(projection):
    """Compare only identical targets and experiments/models, using exact numbers."""
    result = {}
    for row in projection['claims']:
        if not row['numeric_graph_eligible']: continue
        computed = row['computed']
        security = row['kind'] == 'attack-bound'
        profile = computed['comparison_model_sha256'] if security else computed['experiment_sha256']
        key = (row['target']['protocol_sha256'], row['kind'], profile)
        value = int(computed['total_gates_upper_bound']) if security else model.probability(computed['failure_upper_bound'])
        if key not in result or value < result[key][0]: result[key] = (value, row)
    return [r for _, r in result.values()]


def proposal_annex(bundle, scheme, release, root=c.ROOT):
    """Exact closure for a proposal; inclusion confers neither review nor activation."""
    checked = validate(bundle, root)
    chosen = {r['id'] for r in bundle['claims'] if (r['target']['scheme'], r['target']['release']) == (scheme, release)}
    aa, cc = set(), set()
    for identifier in chosen:
        a, b = checked['closure'][identifier]; aa.update(a); cc.update(b)
    subset = {'format': FORMAT, 'assumptions': [a for a in bundle['assumptions'] if a['id'] in aa],
              'claims': [r for r in bundle['claims'] if r['id'] in cc]}
    validate(subset, root)
    d = c.construction(scheme, release, root)
    return {'format': 'crucible-assurance-annex-v1', 'scheme': scheme, 'release': release,
            'specification_sha256': d['specification_sha256'], 'bundle_sha256': c.digest(subset), 'bundle': subset,
            'status': 'author-evidence; review and publication remain separate'}
