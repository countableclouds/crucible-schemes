"""Small deterministic certificates and conditional exact HQC calculations.

This is a trusted repository adapter, not a loader for proposal-supplied code.
The general evidence validator never executes these calculators.
"""
from fractions import Fraction
from crucible_schemes import catalogue as c
from . import assurance, bounds, cat, model

PINNED = {
    ('teaching-dh-kem', '7'): bounds.PINNED['teaching-dh-kem', '7'],
    ('ml-kem', 'compressed-research-v4'): 'f8f5ebb36de31435bd98beb3f51c523694f8bdbb63eee169a35cde6aab641eba',
    ('frodokem', 'anchor-research-v3'): '406ee0397917d81c5d8f01560f14b908e98504f9d40adcc714fe45a93f88dbea',
    ('hqc', 'modeled-research-v3'): '94a3212679bea1202d07ddc2b721c8c275b6cb8e07ec636b966d5f5bce2d7eff'}


def compression_error(q, width):
    """Exhaust all residues, measuring centered reconstruction error exactly."""
    def centered(x): return (x + q//2) % q - q//2
    return max(abs(centered(((q*((((x << width)+q//2)//q) % (1 << width)) + (1 << (width-1))) >> width)-x)) for x in range(q))


def module_support(p):
    q, k, n = int(p['q']), p['rank'], p['n']
    eu, ev = compression_error(q, p['du']), compression_error(q, p['dv'])
    radius = k*n*p['eta1']*(p['eta1'] + p['eta2'] + eu) + p['eta2'] + ev
    return {'method': 'deterministic-coefficient-support', 'u_rounding_radius': eu,
            'v_rounding_radius': ev, 'residual_radius': radius,
            'strict_decoding_threshold': q//4, 'sufficient_for_zero_failure': radius < q//4}


def hqc_assumptions(definition, root=c.ROOT):
    protocols = [model.protocol_identity(definition, cfg, root) for cfg in definition['configurations']]
    scope = {'protocols': protocols, 'experiment': assurance.HONEST['id']}
    return [
        {'id': 'hqc-finite-xof-transfer-v1', 'role': 'distribution-transfer', 'scope': scope,
         'informativeness': 'model-transfer',
         'statement': 'For each named protocol, the average honest disagreement probability with its concrete finite-seed SHAKE expansion is no greater than with independent ideal uniform expansion streams and the same bounded samplers. No additive computational term is included in this conjecture.',
         'challenge': 'Compare the exact concrete and ideal expansion experiments; investigate seed collisions and distribution structure. Sampling without a detected difference does not establish a tiny tail bound.'},
        {'id': 'hqc-correlated-noise-domination-v1', 'role': 'scheme-correctness', 'scope': scope,
         'informativeness': 'model-transfer',
         'statement': 'For each named protocol in the ideal-expansion experiment, the average honest disagreement probability is bounded above by hqc_model_correctness.model_bound(n,w,wr,we,rs_length,repetitions), including its deterministic-tie correction and sampler-density factor. This is a tail-domination conjecture, not equality of the actual correlated noise distribution with independent Bernoulli noise.',
         'challenge': 'Seek a tuple and a rigorous lower bound exceeding its stated majorant, or a justified confidence test under the exact sampling experiment. Correlations alone refute an IID identity, not this domination conjecture.'}]


def instantiate(definition, config, assumptions=(), root=c.ROOT):
    identity = definition['scheme'], definition['release']
    if identity not in PINNED or definition['specification_sha256'] != PINNED[identity]:
        return None
    p = config['parameters']; delta = Fraction(0); premises = []; artifacts = []
    if identity[0] == 'teaching-dh-kem':
        details = {'method': 'algebraic-agreement', 'identity': '(g^a)^b=(g^b)^a; identical canonical transcript KDF inputs'}
        artifacts = ['security/proofs/dh-enumeration-v1.txt']
    elif identity[0] == 'ml-kem':
        details = module_support(p)
        if not details['sufficient_for_zero_failure']: return None
        artifacts = ['upstream/crucible/module_compressed_v4_core.py']
    elif identity[0] == 'frodokem':
        if p['CDF'] != [4643,13363,20579,25843,29227,31145,32103,32525,32689,32745,32762,32766,32767] or p['extracted_bits'] != 2 or p['q'] != 32768:
            raise ValueError('Changed Frodo support/rounding')
        radius = 2*p['n']*12**2 + 12
        if radius >= 4096: return None
        details = {'method': 'deterministic-coordinate-support', 'noise_radius': 12,
                   'residual_radius': radius, 'strict_decoding_threshold': 4096,
                   'needs_noise_or_hash_independence': False}
        artifacts = ['upstream/crucible/lattice_frodo_v3.py']
    else:
        from upstream.crucible import hqc_model_correctness as hqc
        raw = hqc.model_bound(p['n'], p['secret_weight'], p['encryption_weight'], p['error_weight'], p['rs_length'], p['rm_repetitions'])
        exponent = hqc.exponent_floor(raw['bound'])
        delta = Fraction(1, 1 << exponent)  # round UP to a compact exact bound
        if delta < raw['bound']: raise ValueError('Incorrect upward rounding')
        details = {'method': 'conditional-exact-rational-calculation', 'calculator_model': hqc.MODEL_ID,
                   'rounding': 'The exact rational majorant is rounded upward to 2^-b.',
                   'bound_exponent': exponent,
                   'rounded_marginal': model.rational(raw['rounded_marginal']),
                   'inner_bound': model.rational(raw['inner_bound']), 'tie_bound': model.rational(raw['tie_bound'])}
        premises = [assurance.ref(a) for a in assumptions]
        if {a['id'] for a in assumptions} != {'hqc-finite-xof-transfer-v1', 'hqc-correlated-noise-domination-v1'}:
            raise ValueError('HQC must retain both concrete-model transfer conjectures')
        artifacts = ['upstream/crucible/hqc_model_correctness.py']
    return {
        'id': 'agreement-v1-' + config['id'][:20], 'kind': 'correctness-bound',
        'target': cat.target(definition, config, root),
        'statement': 'Under the exact stated experiment and every listed premise, honest disagreement is at most the supplied rational. This is a protocol claim; executable conformance, resource aborts and independent review are separate.',
        'requires': {'assumptions': premises, 'claims': []},
        'derivation': {'kind': 'exact-calculation' if identity[0] != 'teaching-dh-kem' else 'supplied-argument',
            'argument': model.file_pin('security/proofs/honest-agreement-v1.txt', root),
            'artifacts': [model.file_pin(path, root) for path in ['crucible_security/correctness.py', *artifacts]]},
        'payload': {'experiment': assurance.HONEST, 'experiment_sha256': c.digest(assurance.HONEST),
            'failure_upper_bound': model.rational(delta), 'honest_abort_upper_bound': None,
            'details': details}}


def parity_counterexample():
    """An exact structural falsification, not an attack on HQC's tail majorant."""
    from upstream.crucible.hqc_model_correctness import marginal
    n, w, wr, we = 7, 1, 2, 2
    p = marginal(n, w, wr, we)
    # In F2[x]/(x^n-1), evaluating at x=1 is parity and a ring homomorphism.
    # parity(x*r2 + y*r1 + e) = w*wr + w*wr + we = we mod 2.
    opposite = (1 - (1-2*p)**n) / 2  # we is even; IID noise has odd mass >0
    return {'format': 'crucible-exact-structural-witness-v1', 'n': n, 'w': w, 'wr': wr, 'we': we,
            'actual_odd_parity_probability': model.rational(Fraction(0)),
            'iid_odd_parity_probability': model.rational(opposite),
            'refuted_statement': 'The full fixed-weight ring-product noise vector is exactly IID Bernoulli with its one-coordinate marginal.',
            'not_refuted': 'The weaker HQC decoder-tail domination conjecture used by our conditional correctness claims.',
            'scope': 'Illustrative ring/noise instance; not an admitted KEM parameter set or a measured decryption failure.'}
