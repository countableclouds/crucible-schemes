"""Draft statement/argument envelope. Validates bindings, never mathematical truth.

Assumption is a role on a premise edge, not a permanent type of statement.
Alternative arguments remain separate. Reading/evidence links are nonlogical.
No submitted code is executed. This is not the website ingestion API.
"""
from fractions import Fraction
from crucible_schemes import catalogue as c
from . import assurance, cat, model

FORMAT = 'crucible-research-formula-draft-v1'
NATIVE_TARGET_MODEL = {
    **cat.MODEL,
    'id': 'cat-20231020-target-goppa-native-draft-v1',
    'problem': 'Recover the sampled honest error under the exact target Goppa key/error distribution, conditioned on successful generation.',
    'success': 'A conditional finite recovery bound transferred from the uniform-systematic experiment by an explicit premise; not KEM game win.',
    'base_uniform_model_sha256': c.digest(cat.MODEL)}


def ref(node):
    return {'id': node['id'], 'sha256': c.digest(node)}


def _text(s):
    assurance._text(s, 16000)


def _fields(row, fields):
    if not isinstance(row, dict) or set(row) != set(fields.split()):
        raise ValueError('Invalid draft record fields')


def validate(bundle, root=c.ROOT):
    _fields(bundle, 'format definitions statements arguments readings evidence')
    if bundle['format'] != FORMAT:
        raise ValueError('Unknown research formula')
    nodes = {}
    inventories = {}
    for kind in ('definitions', 'statements', 'arguments'):
        rows = bundle[kind]
        if not isinstance(rows, list) or len(rows) > 2000:
            raise ValueError('Draft inventory limit')
        inventories[kind] = {}
        for row in rows:
            c.slug(row.get('id'))
            if row['id'] in nodes:
                raise ValueError('Duplicate research identifier')
            nodes[row['id']] = row
            inventories[kind][row['id']] = row

    def resolve(link, kind=None):
        _fields(link, 'id sha256')
        node = nodes.get(link['id'])
        if node is None or ref(node) != link:
            raise ValueError('Missing or changed exact reference')
        if kind and link['id'] not in inventories[kind]:
            raise ValueError('Wrong reference type')
        return node

    for row in bundle['definitions']:
        _fields(row, 'id definition')
        if not isinstance(row['definition'], dict) or len(c.canonical(row)) > 30000:
            raise ValueError('Invalid model definition')

    computed = {}
    for row in bundle['statements']:
        _fields(row, 'id assertion quantifiers scope value')
        _text(row['assertion']); _text(row['quantifiers'])
        _fields(row['scope'], 'protocols model')
        protocols = row['scope']['protocols']
        if not isinstance(protocols, list) or not 1 <= len(protocols) <= 1000 or len(set(protocols)) != len(protocols):
            raise ValueError('Exact nonempty protocol scope required')
        if any(not isinstance(p, str) or not model.HASH.fullmatch(p) for p in protocols):
            raise ValueError('Invalid protocol identity')
        definition = resolve(row['scope']['model'], 'definitions')['definition']
        v = row['value']
        if not isinstance(v, dict) or 'kind' not in v:
            raise ValueError('Typed result required')
        kind = v['kind']
        result = {'lane': None, 'numeric': False}
        if kind == 'kem-attack':
            _fields(v, 'kind bound')
            bound = v['bound']
            checked = model.validate(bound, root)
            if protocols != [bound['target']['protocol_sha256']] or definition != model.MODELS[checked['comparison_model_sha256']]:
                raise ValueError('KEM target/model mismatch')
            result = {'lane': 'kem-attack-upper', 'numeric': checked['meets_success_target'], **checked}
        elif kind == 'correctness':
            _fields(v, 'kind target experiment failure_upper_bound honest_abort_upper_bound')
            assurance.target_check(v['target'], root)
            if protocols != [v['target']['protocol_sha256']] or definition != v['experiment'] or definition != assurance.HONEST:
                raise ValueError('Correctness target/model mismatch')
            model.probability(v['failure_upper_bound'])
            if v['honest_abort_upper_bound'] is not None:
                model.probability(v['honest_abort_upper_bound'])
            result = {'lane': 'honest-correctness-upper', 'numeric': True}
        elif kind == 'native-attack':
            _fields(v, 'kind target distribution cost_gates_upper_bound recovery_probability_lower_bound native_record_sha256')
            assurance.target_check(v['target'], root)
            if v['distribution'] not in ('uniform-systematic', 'target-goppa'):
                raise ValueError('Unknown native experiment')
            expected_model = cat.MODEL if v['distribution'] == 'uniform-systematic' else NATIVE_TARGET_MODEL
            if protocols != [v['target']['protocol_sha256']] or definition != expected_model:
                raise ValueError('Native target/model mismatch')
            if not isinstance(v['cost_gates_upper_bound'], str) or not v['cost_gates_upper_bound'].isdigit() or not 0 < int(v['cost_gates_upper_bound']) < 1 << 4096:
                raise ValueError('Finite native cost required')
            model.probability(v['recovery_probability_lower_bound'])
            if not model.HASH.fullmatch(v['native_record_sha256']):
                raise ValueError('Native source identity required')
            result = {'lane': 'native-decoding-' + v['distribution'], 'numeric': True}
        elif kind in ('hypothesis', 'lemma'):
            _fields(v, 'kind')
        elif kind in ('open-hypothesis', 'security-reduction', 'security-template'):
            _fields(v, 'kind parameters formula')
            if not isinstance(v['parameters'], dict) or not isinstance(v['formula'], str):
                raise ValueError('Named symbolic parameters required')
            _text(v['formula'])
            # These records never supply a security lower-bound graph point.
        else:
            raise ValueError('Unknown result kind')
        computed[row['id']] = result

    for row in bundle['arguments']:
        _fields(row, 'id conclusion premises reasoning artifacts application')
        conclusion = resolve(row['conclusion'], 'statements')
        if not isinstance(row['premises'], list) or len(row['premises']) > 64:
            raise ValueError('Premise inventory limit')
        seen = set()
        for premise in row['premises']:
            _fields(premise, 'statement mode via')
            statement = resolve(premise['statement'], 'statements')
            if statement['id'] in seen:
                raise ValueError('Duplicate premise')
            seen.add(statement['id'])
            if not set(conclusion['scope']['protocols']) <= set(statement['scope']['protocols']):
                raise ValueError('Premise is scoped to another protocol')
            if premise['mode'] == 'assumed':
                if premise['via'] is not None:
                    raise ValueError('Assumed premise cannot silently inherit a proof')
            elif premise['mode'] == 'derived':
                source = resolve(premise['via'], 'arguments')
                if source['conclusion'] != premise['statement']:
                    raise ValueError('Argument proves a different statement')
            else:
                raise ValueError('Unknown premise role')
        model.check_pin(row['reasoning'], root)
        if not isinstance(row['artifacts'], list) or not 1 <= len(row['artifacts']) <= 64:
            raise ValueError('Argument artifacts required')
        for pin in row['artifacts']:
            model.check_pin(pin, root)
        if not isinstance(row['application'], dict) or len(c.canonical(row['application'])) > 30000:
            raise ValueError('Bounded application required')

    closure, visiting = {}, set()
    def walk(identifier, depth=0):
        if identifier in visiting or depth > 64:
            raise ValueError('Circular or overdeep argument')
        if identifier in closure:
            return closure[identifier]
        visiting.add(identifier)
        row = inventories['arguments'][identifier]
        assumed, arguments, statements = set(), {identifier}, {row['conclusion']['id']}
        for p in row['premises']:
            statements.add(p['statement']['id'])
            if p['mode'] == 'assumed':
                assumed.add(p['statement']['id'])
            else:
                aa, rr, ss = walk(p['via']['id'], depth + 1)
                assumed |= aa; arguments |= rr; statements |= ss
        visiting.remove(identifier)
        closure[identifier] = (assumed, arguments, statements)
        return closure[identifier]
    for identifier in inventories['arguments']:
        walk(identifier)

    # An imported attack's stated proof obligations cannot disappear in wrapping.
    # A new argument may derive one, but must still cite its exact assertion.
    for row in bundle['arguments']:
        conclusion = inventories['statements'][row['conclusion']['id']]
        if conclusion['value']['kind'] == 'kem-attack':
            needed = {p['statement'] for p in conclusion['value']['bound']['dependencies'] if p['status'] == 'unproved'}
            _, _, statements = closure[row['id']]
            supplied = {inventories['statements'][i]['assertion'] for i in statements - {conclusion['id']}}
            if not needed <= supplied:
                raise ValueError('An imported attack premise was dropped')

    if not isinstance(bundle['readings'], list) or len(bundle['readings']) > 2000 or not isinstance(bundle['evidence'], list) or len(bundle['evidence']) > 2000:
        raise ValueError('Reading/evidence inventory limit')
    seen_readings = set()
    for reading in bundle['readings']:
        _fields(reading, 'about title meaning why known uncertainty challenge')
        resolve(reading['about'])
        if reading['about']['id'] in seen_readings:
            raise ValueError('Duplicate primary reading')
        seen_readings.add(reading['about']['id'])
        for field in ('title', 'meaning', 'why', 'known', 'uncertainty', 'challenge'):
            _text(reading[field])
    seen_evidence = set()
    for evidence in bundle['evidence']:
        _fields(evidence, 'id about relation scope artifact')
        c.slug(evidence['id']); resolve(evidence['about']); _text(evidence['scope'])
        if evidence['id'] in seen_evidence:
            raise ValueError('Duplicate evidence link')
        seen_evidence.add(evidence['id'])
        if evidence['relation'] not in ('explains', 'supports', 'challenges', 'reproduces'):
            raise ValueError('Unknown evidence relation')
        model.check_pin(evidence['artifact'], root)
    return {**inventories, 'nodes': nodes, 'closure': closure, 'computed': computed}


def project(bundle, *, accepted=(), reviews=None, reviewed_only=False, root=c.ROOT):
    checked = validate(bundle, root)
    known_hashes = {c.digest(n) for n in bundle['statements']}
    accepted = set(accepted)
    if not accepted <= known_hashes:
        raise ValueError('Acceptance must cite exact statement versions')
    decisions = {}
    for review in reviews or []:
        _fields(review, 'sha256 decision reviewer reference')
        if not model.HASH.fullmatch(review['sha256']) or review['sha256'] in decisions:
            raise ValueError('Invalid or duplicate review')
        if review['decision'] not in ('accepted', 'disputed', 'refuted', 'withdrawn'):
            raise ValueError('Unknown review decision')
        _text(review['reviewer']); _text(review['reference'])
        decisions[review['sha256']] = review['decision']
    rows = []
    for argument in bundle['arguments']:
        aa, rr, ss = checked['closure'][argument['id']]
        statuses = {i: decisions.get(c.digest(checked['nodes'][i]), 'pending') for i in rr | ss}
        missing = sorted(i for i in aa if c.digest(checked['statements'][i]) not in accepted)
        unfilled = sorted(i for i in aa if checked['statements'][i]['value']['kind'] == 'open-hypothesis')
        blocked = sorted(i for i, status in statuses.items() if status in ('refuted', 'withdrawn'))
        pending = sorted(i for i in rr if statuses[i] != 'accepted')
        permitted = not (missing or unfilled or blocked or (reviewed_only and pending))
        result = checked['computed'][argument['conclusion']['id']]
        lane = result['lane']
        rows.append({'argument': ref(argument), 'conclusion': argument['conclusion'],
                     'assumed': [ref(checked['statements'][i]) for i in sorted(aa)],
                     'unaccepted': missing, 'unfilled': unfilled, 'blocked': blocked,
                     'disputed': sorted(i for i, s in statuses.items() if s == 'disputed'),
                     'unreviewed_arguments': pending, 'conditional_route_available': permitted,
                     'lane': lane,
                     'common_graph_eligible': bool(permitted and result['numeric'] and lane in ('kem-attack-upper', 'honest-correctness-upper')),
                     'native_view_eligible': bool(permitted and result['numeric'] and lane and lane.startswith('native-decoding-'))})
    return {'format': 'crucible-research-projection-draft-v1', 'bundle_sha256': c.digest(bundle),
            'accepted': sorted(accepted), 'reviewed_only': reviewed_only, 'routes': rows}


def rsa_win_upper(inversion_success_cap, prechallenge_decaps, modulus_bits):
    """Exact conditional ROM arithmetic; inputs are hypotheses, not estimates.

    The caller must supply an inversion cap for the *whole reduction* budget.
    No conversion from A's gate count to that budget is supplied by this helper.
    """
    if not isinstance(inversion_success_cap, Fraction) or not 0 <= inversion_success_cap <= 1:
        raise ValueError('An exact inversion success cap is required')
    if type(prechallenge_decaps) is not int or not 0 <= prechallenge_decaps <= 2**64:
        raise ValueError('Invalid prechallenge query count')
    if type(modulus_bits) is not int or not 2 <= modulus_bits <= 16384:
        raise ValueError('Invalid modulus size')
    bad = min(Fraction(1), Fraction(prechallenge_decaps, 1 << (modulus_bits - 1)))
    return min(Fraction(1), (1 + inversion_success_cap + bad) / 2)
