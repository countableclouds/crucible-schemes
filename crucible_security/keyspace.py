"""A full-KEM key-support membership attack; no lattice heuristic is used.

For the reduced-message ML-KEM research release, K=G(m||H(pk))[:32].
Enumerate all messages and test membership of the challenge key in that set.
This deliberately loose attack does not need to recover a secret, decrypt, or
assume correctness. It ignores the challenge ciphertext, which is permitted.
"""
from fractions import Fraction
from crucible_schemes import catalogue as c
from . import circuits, model, ram, sponge

IDENTITY = ('ml-kem', 'compressed-research-v4')
SPEC = 'f8f5ebb36de31435bd98beb3f51c523694f8bdbb63eee169a35cde6aab641eba'


def domains(p):
    if (p['n'], p['rank'], p['eta1'], p['eta2'], p['du'], p['dv']) in (
            (256, 2, 3, 2, 10, 4), (256, 3, 2, 2, 10, 4)):
        return b'', b''
    prefix = b'Crucible/module-compressed-v4/'
    suffix = b'\0' + p['n'].to_bytes(2, 'little') + bytes(p[k] for k in ('rank', 'eta1', 'eta2', 'du', 'dv'))
    return tuple(prefix + role + suffix for role in (b'public-key-hash', b'encapsulation'))


def membership(g, public_key, test_key, parameters):
    """Execute only tiny instances; the symbolic bound supports all six stages."""
    n = parameters['message_bits']
    if n > 8 or len(test_key) != 32:
        raise ValueError('Executable demonstration is limited to at most 256 candidates')
    public_domain, encaps_domain = domains(parameters)
    h = sponge.sha3(g, public_domain + public_key)
    test = circuits.bits(int.from_bytes(test_key, 'little'), 256)
    found = 0
    for m in range(1 << n):
        key = sponge.sha3(g, encaps_domain + m.to_bytes(n//8, 'little') + h, 512)[:32]
        equal = circuits.equal(g, circuits.bits(int.from_bytes(key, 'little'), 256), test)
        found = g.xor(g.xor(found, equal), g.and_(found, equal))
    return found


def instantiate(definition, config, root=c.ROOT):
    if (definition['scheme'], definition['release']) != IDENTITY or definition['specification_sha256'] != SPEC:
        raise ValueError('No key-support theorem for this construction')
    p = config['parameters']
    if p['message_bits'] != p['n'] or p['message_bytes'] * 8 != p['n'] or config['sizes']['shared_secret'] != 32:
        raise ValueError('The exact entropy/key-length binding changed')
    public_domain, encaps_domain = domains(p)
    n = p['message_bits']
    prep = sponge.sha3_gates(len(public_domain) + config['sizes']['public_key'])
    per_message = sponge.sha3_gates(len(encaps_domain) + p['message_bytes'] + 32, 512) + circuits.equality_gates(256) + 3
    online = (1 << n) * per_message
    win = 1 - Fraction(1 << n, 1 << 257)
    result = {
        'format': model.CIRCUIT_FORMAT, 'id': 'key-support-v1-' + config['id'][:20],
        'label': 'Exhaustive derived-key membership (loose baseline)',
        'target': {'scheme': definition['scheme'], 'release': definition['release'],
                   'configuration': config['id'], 'parameters': p,
                   'specification_sha256': SPEC, 'protocol_sha256': model.protocol_identity(definition, config, root)},
        'comparison_model_sha256': model.CIRCUIT_MODEL_SHA256, 'evidence_kind': 'proof-supplied',
        'statement': 'Enumerate the complete message support and accept a real test key iff it occurs among the derived keys. The supplied argument bounds the game-win probability without any assumption of honest correctness or hash randomness. Independent review pending.',
        'success': {'kind': 'IND-CCA-game-win-probability', 'probability_lower_bound': model.rational(win)},
        'cost': {'kind': 'finite-cutoff-upper-bound', 'constants': {'messages': str(1 << n), 'per_message': str(per_message)},
                 'preprocessing_gates': str(prep), 'online_gates': {'mul': [{'ref': 'messages'}, {'ref': 'per_message'}]},
                 'live_bits_upper_bound': str(prep + online + 8*config['sizes']['public_key'] + 2048),
                 'depth_upper_bound': str(prep + online), 'decapsulation_queries': '0'},
        'proof': model.file_pin('security/proofs/key-support-v1.txt', root),
        'artifacts': [model.file_pin(path, root) for path in ('crucible_security/keyspace.py',
            'crucible_security/sponge.py', 'crucible_security/keccak.py', 'crucible_security/circuits.py',
            'upstream/crucible/module_compressed_v4_core.py', 'security/proofs/keccak-circuit-v1.txt')],
        'dependencies': [
            {'id': 'honest-experiment', 'status': 'specified', 'statement': 'The pinned honest encapsulation derives a 256-bit key from its n-bit message and public-key hash.'},
            {'id': 'support-cardinality', 'status': 'proved-in-supplied-argument', 'statement': 'For each public key there are at most 2^n possible derived keys, even with arbitrary hash collisions.'},
            {'id': 'gate-recipes', 'status': 'proved-in-supplied-argument', 'statement': 'The explicit SHA3, equality and Boolean OR recipes have the supplied fixed counts.'}],
    }
    model.validate(result, root)
    return ram.from_circuit(result, root)
