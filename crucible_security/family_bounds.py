"""Proof bindings for the exact EC research release and two McEliece releases."""
from fractions import Fraction
import json
from crucible_schemes import catalogue as c
from . import circuits, decoding, elliptic, keccak, model, x25519

PINNED = {
    ('dhkem-x25519','1'): '64279fe49119ff437e505b7ccf4e06d8ed573ae1ed8d124d5202ebad98d37025',
    ('dhkem-x25519','curve-compressed-v2'): 'fa42dd6342f30e6c84f41b5b7d46da416ef911b021f4ec724e62d27b731a54b5',
    ('classic-mceliece','length-research-v1'): '1b4b6432b4e13b19f0be847b9968cc84b626ebe93b64f268202d07e3bd6c9aa2',
    ('classic-mceliece','20221023-oqs016-v1'): '67383a4ebe2954b85d65b2510736b25566aa9be572f219fde18d09e88feabece',
}
MCELIECE_PARAMETERS = {
    'Classic-McEliece-348864': (3488,12,64),
    'Classic-McEliece-460896': (4608,13,96),
    'Classic-McEliece-6688128': (6688,13,128),
    'Classic-McEliece-6960119': (6960,13,119),
    'Classic-McEliece-8192128': (8192,13,128),
}


def _record(definition, config, attack, label, constants, proof, artifacts, premises, root):
    preprocessing = constants['preprocessing']
    total = sum(value for key,value in constants.items() if key != 'candidate_count')
    result = {
        'format':model.CIRCUIT_FORMAT,
        'id':attack+'-'+config['id'][:20], 'label':label,
        'target':{'scheme':definition['scheme'],'release':definition['release'],
                  'configuration':config['id'],'parameters':config['parameters'],
                  'specification_sha256':definition['specification_sha256'],
                  'protocol_sha256':model.protocol_identity(definition,config,root)},
        'comparison_model_sha256':model.CIRCUIT_MODEL_SHA256,
        'evidence_kind':'proof-supplied',
        'statement':'The supplied finite public-input attack recovers the honest KEM secret with certainty under the pinned construction, then distinguishes by key equality within this budget. Independent mathematical review is pending.',
        'success':{'kind':'IND-CCA-game-win-probability',
                   'probability_lower_bound':model.rational(model.recovery_to_win(Fraction(1),256))},
        'cost':{'kind':'finite-cutoff-upper-bound',
                'constants':{key:str(value) for key,value in constants.items()},
                'preprocessing_gates':{'ref':'preprocessing'},
                'online_gates':{'add':[{'ref':key} for key in constants if key not in ('preprocessing','candidate_count')]},
                'live_bits_upper_bound':str(total+8*(config['sizes']['public_key']+config['sizes']['ciphertext'])+256+16384),
                'depth_upper_bound':str(total), 'decapsulation_queries':'0'},
        'proof':model.file_pin('security/proofs/'+proof,root),
        'artifacts':[model.file_pin(path,root) for path in [
            'crucible_security/family_bounds.py','crucible_security/circuits.py',
            'security/proofs/circuit-recipes-v1.txt',*artifacts]],
        'dependencies':[
            {'id':'honest-experiment','status':'specified',
             'statement':'The exact pinned successful honest key-generation and encapsulation distribution; the full 256-bit KEM output.'},
            *[{'id':name,'status':'proved-in-supplied-argument','statement':statement} for name,statement in premises],
        ],
    }
    model.validate(result,root)
    return result


def instantiate(definition, config, root=c.ROOT):
    identity = definition['scheme'],definition['release']
    if identity not in PINNED:
        return []
    if definition['specification_sha256'] != PINNED[identity]:
        raise ValueError('Family theorem has not been bound to this changed specification')
    if config['sizes']['shared_secret'] != 32:
        raise ValueError('Family theorem expects a 256-bit shared key')
    params = config['parameters']
    if identity == ('dhkem-x25519','1'):
        if params != {'curve':'X25519','kdf':'HKDF-SHA256','kem_id':'0x0020'} or config['sizes']['public_key'] != 32 or config['sizes']['ciphertext'] != 32:
            raise ValueError('Unexpected RFC 9180 KEM profile')
        return [_record(definition,config,'x25519-bsgs-v1','Deterministic X25519 BSGS and exact labeled HKDF',x25519.cost(),
            'x25519-bsgs-v1.txt',['crucible_security/elliptic.py','crucible_security/x25519.py','security/proofs/ec-bsgs-v1.txt','upstream/crucible/dhkem_x25519.py'],[
                ('standard-group','RFC 7748 fixes the prime field, prime-order base point and subgroup; honest clamped scalars are nonzero modulo that order.'),
                ('sign-and-cofactor','Lifting each honest u-coordinate chooses a point up to sign. BSGS recovers a scalar for that lift; the final u-coordinate is invariant under the remaining signs.'),
                ('exact-hkdf','The supplied circuit evaluates the actual RFC 9180 base KEM labeled HKDF and context. It does not assume HKDF or X25519 hardness.')],root)]
    if identity[0] == 'dhkem-x25519':
        p,q,a,b = (params[key] for key in ('p','q','a','b'))
        w = 8*((p.bit_length()+7)//8)
        if p%4 != 3 or q <= 3 or config['sizes']['public_key'] != 1+w//8 or config['sizes']['ciphertext'] != 1+w//8:
            raise ValueError('Unsupported EC encoding or group parameters')
        folder = root/'schemes'/identity[0]/'constructions'/identity[1]
        manifest = next(x for x in c.read(folder/definition['specification_source']) if x['id']==config['alias'])
        domain = bytes.fromhex(manifest['kdf']['domain_hex'])
        encoded_parameters = json.dumps({key:params[key] for key in ('p','a','b','q','g')},sort_keys=True,separators=(',',':')).encode()
        transcript_bytes = len(domain)+20+len(params['transcript_profile'].encode())+len(encoded_parameters)+3*(1+w//8)
        constants = elliptic.bsgs_cost(p,q,w)
        constants['decode_inputs'] = 2*elliptic.decompress_gates(p,w)
        constants['hash_and_key_equality'] = circuits.sha256_gates(transcript_bytes)+circuits.equality_gates(256)
        return [_record(definition,config,'ec-bsgs-v1','Deterministic complete-point EC BSGS',constants,
            'ec-bsgs-v1.txt',['crucible_security/elliptic.py','upstream/crucible/ec_compressed.py','upstream/crucible/ec_parameters.json'],[
                ('certified-group','The pinned prime certificates, curve equation and qG=infinity establish the prime-order subgroup used by honest sampling.'),
                ('complete-arithmetic','The supplied total affine formulas handle infinity, doubling and vertical pairs. Deterministic BSGS recovers an equivalent scalar and the exact shared point.'),
                ('concrete-kdf','Point compression, framing and the actual SHA-256 circuit yield the pinned full KEM output; no hash-hardness or random-oracle premise is used.')],root)]
    if identity[1] == 'length-research-v1':
        n,m,t = (params[key] for key in ('n','m','t'))
        if (m,t) != (12,64) or not 768 < n <= 3488 or n%8:
            raise ValueError('Outside the pinned shortened-Goppa domain')
    else:
        n,m,t = MCELIECE_PARAMETERS[params['parameter_set']]
    r = m*t
    if config['sizes']['ciphertext'] != (r+7)//8 or config['sizes']['public_key'] != r*((n-r+7)//8):
        raise ValueError('Unexpected systematic matrix or syndrome encoding')
    candidates = [(method,decoding.search_cost(n,r,t,method)) for method in ('weight','tail')]
    method,cost = min(candidates,key=lambda row:row[1]['preprocessing']+row[1]['candidates']*row[1]['per_candidate'])
    constants = {'preprocessing':cost['preprocessing'],'search':cost['candidates']*cost['per_candidate'],
                 'candidate_count':cost['candidates'],
                 'hash_and_key_equality':keccak.shake256_gates(1+(n+7)//8+(r+7)//8)+circuits.equality_gates(256)}
    return [_record(definition,config,'mceliece-'+method+'-v1',
        'Complete McEliece '+('weight-t syndrome enumeration' if method=='weight' else 'systematic-tail enumeration'),
        constants,'mceliece-complete-search-v1.txt',
        ['crucible_security/decoding.py','crucible_security/keccak.py','security/proofs/keccak-circuit-v1.txt'],[
            ('goppa-distance','The supplied binary square-free Goppa distance argument gives d>=2t+1 for the pinned support and polynomial, including shortened research lengths.'),
            ('complete-search','The selected complete finite search includes the unique weight-t error for every valid honest public key and ciphertext; no random-code or independence heuristic is used.'),
            ('concrete-kdf','The pinned non-pc construction derives SHAKE256(0x01 || e || C,32). The supplied bit circuit counts its concrete evaluation without a random-oracle premise.')],root)]
