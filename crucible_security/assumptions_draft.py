"""Build worked applications of the draft research formula, without publication.

python3 -m crucible_security.assumptions_draft [--check]
"""
import argparse
from decimal import Decimal
from fractions import Fraction
import hashlib
import html
import json
from pathlib import Path

from crucible_schemes import catalogue as c
from . import assurance, cat, model, research_formula as f

SOURCE_BUNDLE = 'reports/assurance/bundle.json'
SOURCE_SHA = 'c0c9a5d9b57ae91b0a42468f0d6c53ab5f20798263fc85219efe73bd9c4416dc'
NATIVE_SOURCE = 'reports/security/evidence/evidence.json'
RSA_SPEC = 'a507190de32f906b55ca8a83f0f7732c0302795b4e06ec3c738743d4edf07e6e'
RSA_NOTE = 'research/assumptions-draft/rsa-argument.txt'
CAT_NOTE = 'research/assumptions-draft/cat-application.txt'
ROM = {
    'id': 'rsa-v4-framed-kdf-random-oracle-reduction-draft-v1',
    'variant': 'Replace the entire framed SHA-256 KDF with a classical random oracle to 256 bits; keep the pinned RSA protocol otherwise.',
    'game': 'Single-target real-versus-random KEM; adaptive classical hash and at most 2^64 total decapsulation queries; challenge ciphertext forbidden only after challenge.',
    'advantage': '2*Pr[correct challenge-bit guess]-1',
    'key_distribution': 'Any exact success-conditioned distribution D of the pinned bounded key generator; hardness must bind its environment/schedule or quantify over all such D.',
    'resources': 'Explicit adversary, query and whole-reduction budgets. No completed elementary-gate overhead certificate.',
    'concrete_transfer': 'No transfer to concrete SHA-256 is supplied.'}


def build(root=c.ROOT):
    original = c.read(root / SOURCE_BUNDLE)
    if c.digest(original) != SOURCE_SHA:
        raise ValueError('Historical assurance source changed')
    assurance.validate(original, root)
    native = c.read(root / NATIVE_SOURCE)
    if native['model'] != cat.MODEL or native['model_sha256'] != c.digest(cat.MODEL):
        raise ValueError('Native model changed')
    bundle = {'format': f.FORMAT, 'definitions': [], 'statements': [], 'arguments': [], 'readings': [], 'evidence': []}
    examples = {}

    def definition(identifier, body):
        node = {'id': identifier, 'definition': body}
        bundle['definitions'].append(node)
        return node

    ram = definition('ram-kem-game', model.MODEL)
    honest = definition('honest-agreement', assurance.HONEST)
    native_model = definition('cat-native-model', cat.MODEL)
    native_target_model = definition('cat-target-native-model', f.NATIVE_TARGET_MODEL)
    rom = definition('rsa-idealized-game', ROM)
    algebra = definition('exact-integer-algebra', {'domain': 'Exact integer and modular arithmetic; stated valid prime factors and encodings.', 'computation': 'Mathematical protocol; no executable-conformance or resource-exhaustion guarantee.'})

    def statement(identifier, assertion, quantifiers, protocols, definition, value):
        row = {'id': identifier, 'assertion': assertion, 'quantifiers': quantifiers,
               'scope': {'protocols': list(protocols), 'model': f.ref(definition)}, 'value': value}
        bundle['statements'].append(row)
        return row

    def premise(statement, argument=None):
        return {'statement': f.ref(statement), 'mode': 'derived' if argument else 'assumed', 'via': f.ref(argument) if argument else None}

    def argument(identifier, conclusion, premises, note, artifacts, application):
        row = {'id': identifier, 'conclusion': f.ref(conclusion), 'premises': premises,
               'reasoning': model.file_pin(note, root),
               'artifacts': [model.file_pin(p, root) for p in artifacts], 'application': application}
        bundle['arguments'].append(row)
        return row

    def reading(node, title, meaning, why, known, uncertainty, challenge):
        bundle['readings'].append({'about': f.ref(node), 'title': title, 'meaning': meaning,
                                  'why': why, 'known': known, 'uncertainty': uncertainty, 'challenge': challenge})

    # Existing exact main-graph attacks: no invented hash-randomness premise.
    for row in original['claims']:
        if not row['id'].startswith('attack-ram-key-support-'):
            continue
        t = row['target']; n = t['parameters']['n']
        s = statement(row['id'], row['statement'], 'There exists the specified finite classical attacker; probability is over the exact KEM game.', [t['protocol_sha256']], ram,
                      {'kind': 'kem-attack', 'bound': row['payload']['bound']})
        a = argument('derive-' + row['id'], s, [], row['derivation']['argument']['path'],
                     [SOURCE_BUNDLE, 'security/proofs/key-support-v1.txt'], {'source': assurance.ref(row), 'message_bits': n})
        if n == 8:
            examples['attack'] = f.ref(s)
            reading(s, 'A real point with no extra probabilistic assumption',
                    'Enumerate every possible derived key for the reduced n=8 construction. The actual key always belongs to that set.',
                    'This supplies a finite upper bound on attack cost for the common KEM graph.',
                    '99,777,088 RAM-gate equivalents; game-win at least 1-2^-249, under the supplied support and cost arguments.',
                    'Independent review is pending. This is a reduced research construction, not standardized ML-KEM-512.',
                    'Challenge support membership, the concrete circuit count or the game conversion. Hash collisions do not defeat the upper bound: they only shrink the support.')

    # Existing conditional correctness, preserving both quantified hypotheses.
    hqc_premises = {}
    for old in original['assumptions']:
        if not old['id'].startswith('hqc-'):
            continue
        s = statement(old['id'], old['statement'], 'For every exact protocol listed in scope; average honest disagreement under the named experiment.', old['scope']['protocols'], honest, {'kind': 'hypothesis'})
        hqc_premises[old['id']] = s
        reading(s, 'Concrete expansion transfer' if 'xof' in old['id'] else 'Correlated-noise tail domination', old['statement'],
                'This premise is reused by 66 exact HQC correctness applications.',
                'The majorant is calculated with exact rational arithmetic; that does not establish this premise.',
                'This is a strong unproved conjecture. Tiny failure tails cannot be established by ordinary round-trip sampling.', old['challenge'])
    for row in original['claims']:
        if row['kind'] != 'correctness-bound' or row['target']['scheme'] != 'hqc':
            continue
        t = row['target']; p = row['payload']
        s = statement(row['id'], row['statement'], assurance.HONEST['quantifiers'], [t['protocol_sha256']], honest,
                      {'kind': 'correctness', 'target': t, **{k: p[k] for k in ('experiment', 'failure_upper_bound', 'honest_abort_upper_bound')}})
        a = argument('derive-' + row['id'], s, [premise(hqc_premises[r['id']]) for r in row['requires']['assumptions']], row['derivation']['argument']['path'],
                     [SOURCE_BUNDLE, 'upstream/crucible/hqc_model_correctness.py'], {'source': assurance.ref(row), 'calculation': p['details']})
        if 'hqc' not in examples:
            examples['hqc'] = f.ref(s)
            reading(s, 'An honest failure bound with two visible conjectures',
                    'For this HQC research configuration, the exact model calculation gives delta <= 2^-407 if both listed transfer conjectures hold.',
                    'Selecting both premises enables the conditional correctness point; withdrawing either removes this route.',
                    'The rounded-up rational bound and exact source configuration are inherited without changing their values.',
                    'The statement is average honest agreement, conditioned on successful generation. Generation abort probability and executable conformance remain separate.',
                    'A rigorously larger failure probability in this exact experiment contradicts the bound. A generic observation that noise is correlated does not refute tail domination.')

    # Refine CAT's broad informal obligations into per-record finite assertions.
    for wrapped in native['records']:
        r = wrapped['record']
        if wrapped['record_sha256'] != c.digest(r):
            raise ValueError('Native record changed')
        for pin in r['artifact_pins']:
            model.check_pin(pin, root)
        t = r['target']; ns = r['native']; suffix = c.digest(r)[:24]
        ps = [t['protocol_sha256']]
        cost = ns['cost_gates']
        p = model.rational(Fraction(Decimal(ns['intervals']['prob2']['lower'])))
        binding = {'native_record': r, 'native_record_sha256': c.digest(r), 'probability_source': 'prob2.lower; exact decimal to rational'}
        source_name = 'native record ' + c.digest(r)
        cost_s = statement('cat-cost-' + suffix, f'The finite meta-circuit in {source_name} evaluates using at most {cost} CAT-native gates.',
                           'For every admissible input and internal random draw at the exact pinned circuit parameters.', ps, native_model, {'kind': 'hypothesis'})
        success_s = statement('cat-success-' + suffix, f'The finite attack in {source_name} returns the sampled error with probability at least {p["numerator"]}/{p["denominator"]} in the uniform-systematic-matrix experiment.',
                              'Average over the pinned uniform matrix, sampled weight-W error and attack randomness; by this circuit completion, without further amplification.', ps, native_model, {'kind': 'hypothesis'})
        transfer_s = statement('cat-transfer-' + suffix, f'For the same finite attack in {source_name}, sampled-error recovery probability under this exact target Goppa distribution is no smaller than under the pinned uniform-systematic distribution. No additive loss is included.',
                               'Compare the two average recovery experiments at identical finite attack parameters; target generation is conditioned on success.', ps, native_target_model, {'kind': 'hypothesis'})
        v = {'kind': 'native-attack', 'target': t, 'distribution': 'uniform-systematic',
             'cost_gates_upper_bound': cost, 'recovery_probability_lower_bound': p, 'native_record_sha256': c.digest(r)}
        uniform_s = statement('cat-uniform-result-' + suffix, 'Conditional finite native recovery bound, retaining its exact success/cost pair.', 'There exists this specified attack in the uniform systematic matrix experiment.', ps, native_model, v)
        uniform_a = argument('derive-cat-uniform-' + suffix, uniform_s, [premise(cost_s), premise(success_s)], CAT_NOTE, [NATIVE_SOURCE, 'crucible_security/cat.py'], binding)
        target_s = statement('cat-target-result-' + suffix, 'Conditional native decoding bound for the target distribution; no complete KEM conversion supplied.', 'There exists this specified attack on this exact conditioned Goppa target distribution.', ps, native_target_model, {**v, 'distribution': 'target-goppa'})
        target_a = argument('derive-cat-target-' + suffix, target_s, [premise(uniform_s, uniform_a), premise(transfer_s)], CAT_NOTE, [NATIVE_SOURCE], {'target': t, 'missing_kem_bridge': ['key derivation and comparison', 'gate-basis conversion', 'preprocessing accounting', 'complete game reduction']})
        if 'native' not in examples:
            examples['native'] = f.ref(target_s)
            reading(target_s, 'A conditional CAT point that stays in its native view',
                    f'This finite native decoding circuit costs at most {cost} native gates and recovers the sampled error with probability at least {ns["intervals"]["prob2"]["lower"]} if its three premises hold.',
                    'Success, cost and applicability can be challenged independently. The assumptions are attached to this precise parameter record.',
                    'The pinned prediction uses the collision-adjusted prob2 lower endpoint. Four earlier toy calibrations are diagnostic evidence.',
                    'No complete KEM wrapper or preprocessing conversion exists here; accepting every premise still cannot admit this result to the common KEM graph.',
                    'A cost counterexample concerns COST; a statistically justified success shortfall concerns SUCCESS or TRANSFER in the exact sampled experiment.')
            for node, title, challenge in (
                    (cost_s, 'Finite cost premise', 'Exhibit an admissible execution whose charged native operations exceed the bound.'),
                    (success_s, 'Uniform-instance success premise', 'Supply a rigorous contrary success bound or a predeclared statistical test under the exact uniform experiment.'),
                    (transfer_s, 'Goppa applicability premise', 'Test the exact Goppa distribution, not uniform toy matrices; explain whether the sampled error or merely another syndrome solution was recovered.')):
                reading(node, title, node['assertion'], 'One separately challengeable component of a conditional native estimate.',
                        'The original CAT record, version and parameters are pinned.',
                        'Unproved; predictor arithmetic is not a proof of this statement.' + (' The distribution transfer assumes no loss, a particularly strong condition.' if node == transfer_s else ''), challenge)

    # A concrete mathematical lemma shared by correctness and a ROM reduction.
    d = c.construction('rsa-kem', '4', root)
    if d['specification_sha256'] != RSA_SPEC:
        raise ValueError('RSA application needs reinspection for the changed specification')
    targets = [cat.target(d, cfg, root) for cfg in d['configurations']]
    lemma = statement('rsa-v4-permutation', 'For every successfully generated valid key, z -> z^65537 mod N is a permutation of all Z_N; raising to d is its inverse, including for nonunits.',
                      'Every successful key and every z in 0..N-1, at every scoped configuration.', [t['protocol_sha256'] for t in targets], algebra, {'kind': 'lemma'})
    lemma_a = argument('derive-rsa-v4-permutation', lemma, [], RSA_NOTE, ['upstream/crucible/rsa_v4.py'], {'specification_sha256': RSA_SPEC, 'method': 'Certified distinct primes; Fermat including zero cases; CRT.'})
    reading(lemma, 'One lemma reused by two kinds of claim',
            'The public RSA map is invertible for every allowed input, even when that input shares a factor with N.',
            'Correctness and the idealized security reduction both derive from this exact lemma.',
            'The source uses certified primes and checks the inverse exponent; a supplied arithmetic argument is attached.',
            'No claim that the prime distribution is uniform or hard to factor follows.',
            'A valid generated key and input violating the identity would refute the lemma. Breaking RSA inversion computationally would not refute the algebra.')
    for cfg, t in zip(d['configurations'], targets):
        ps = [t['protocol_sha256']]; suffix = cfg['id'][:24]; bits = cfg['parameters']['modulus_bits']
        if cfg['parameters']['e'] != '010001':
            raise ValueError('Unexpected RSA exponent')
        corr = statement('rsa-agreement-' + suffix, 'Honest encapsulation and decapsulation agree exactly, conditioned on successful generation.',
                         assurance.HONEST['quantifiers'], ps, honest,
                         {'kind': 'correctness', 'target': t, 'experiment': assurance.HONEST, 'failure_upper_bound': model.rational(Fraction(0)), 'honest_abort_upper_bound': None})
        argument('derive-rsa-agreement-' + suffix, corr, [premise(lemma, lemma_a)], RSA_NOTE, ['upstream/crucible/rsa_v4.py'], {'target': t, 'KDF': 'Identical deterministic framed SHA-256 inputs; no hash-security premise.'})
        reduction = statement('rsa-reduction-' + suffix, 'For every bounded classical adversary A in the idealized KEM game there is the described inverter R(A) with Adv_KEM(A) <= Pr[R(A) inverts] + min(1,q_pre/2^(n-1)).',
                              'For each exact success-conditioned key distribution D, every bounded classical A and its query limits; challenge z uniform over all Z_N.', ps, rom,
                              {'kind': 'security-reduction', 'parameters': {'modulus_bits': bits, 'whole_reduction_gate_budget': None}, 'formula': 'Adv_KEM(A) <= Pr[Invert_D(R(A))] + min(1,q_pre/2^(n-1))'})
        red_a = argument('derive-rsa-reduction-' + suffix, reduction, [premise(lemma, lemma_a)], RSA_NOTE, ['upstream/crucible/rsa_v4.py'], {'target': t, 'modulus_lower_bound': '2^' + str(bits-1), 'oracle_simulation': 'Lazy consistent tables indexed by canonical ciphertext; at most q_H public exponentiations plus parsing, tables and randomness.', 'gate_ledger_complete': False})
        # A useful unfilled hypothesis is retained without inventing a strength.
        h = statement('rsa-inversion-template-' + suffix, 'For the exact distribution D and solver/resource class, every inverter within total budget B recovers the sampled RSA root with probability at most epsilon.',
                      'Universal over bounded classical inversion algorithms, including preprocessing and the complete reduction simulator; average over D and uniform root.', ps, rom,
                      {'kind': 'open-hypothesis', 'parameters': {'D_environment_or_schedule_scope': None, 'solver_resource_model': None, 'B': None, 'epsilon': None}, 'formula': 'sup_{I in class, work(I)<=B} Pr[Invert_D(I)] <= epsilon'})
        conditional = statement('rsa-security-template-' + suffix, 'If the inversion cap applies to the complete reduction R(A), the idealized KEM game-win probability obeys the stated upper bound.',
                                'For adversaries A whose whole reduction satisfies the specified inversion budget and whose q_pre is declared.', ps, rom,
                                {'kind': 'security-template', 'parameters': {'modulus_bits': bits, 'epsilon': None, 'q_pre': None, 'reduction_budget_certificate': None}, 'formula': 'Pr[win] <= min(1,(1+epsilon+min(1,q_pre/2^(n-1)))/2)'})
        argument('derive-rsa-security-template-' + suffix, conditional, [premise(reduction, red_a), premise(h)], RSA_NOTE, ['crucible_security/research_formula.py'], {'target': t, 'arithmetic': 'rsa_win_upper; evaluated only after an applicable inversion cap is supplied.', 'concrete_SHA256_transfer': 'not supplied'})
        if cfg == d['configurations'][-1]:
            examples['rsa_correctness'] = f.ref(corr)
            examples['security'] = f.ref(conditional)
            examples['rsa_reduction'] = f.ref(reduction)
            examples['rsa_hypothesis'] = f.ref(h)
            reading(corr, 'Perfect agreement, independent of a hash-security hypothesis', 'The RSA identity restores exactly the encapsulated integer. Equal deterministic KDF inputs yield equal keys.',
                    'Adds a supplied perfect-agreement argument for every one of the 50 RSA configurations.',
                    'The argument covers nonunits; the shared permutation lemma is explicitly reused.',
                    'Independent review and executable refinement remain separate; the generation-abort probability is unknown.',
                    'A valid honest mismatch would challenge the specification argument or implementation conformance; identify which.')
            reading(conditional, 'Scheme security from a simpler mathematical problem',
                    'An idealized KEM distinguisher would give an RSA inverter. A bound on that inverter can bound the KEM adversary’s success.',
                    'This expresses a reduction to an independent problem, instead of assuming the complete KEM is secure.',
                    'The query-loss formula, exact target and supplied simulator argument are explicit for all 50 configurations.',
                    'The inversion cap, distribution binding, full gate-overhead certificate and concrete-hash transfer are unfilled. No numerical security lower bound is claimed.',
                    'Challenge the simulator, the hardness hypothesis once instantiated, its target distribution or its resource applicability. These are distinct objections.')
            reading(h, 'The hardness hypothesis we would need', h['assertion'], 'This is the replaceable input to the security reduction.',
                    'The inversion experiment and quantifier direction are explicit.',
                    'Budget, probability cap, resource class and generation-environment scope are intentionally unfilled; this template cannot be selected as an established numerical assumption.',
                    'Once instantiated, an inverter exceeding epsilon within B under the same distribution would challenge it. A factoring algorithm can supply an inverter; the converse is not asserted.')

    # Evidence-about links never create hidden premise edges or review decisions.
    for key, note in [('attack', 'research/justifications/key-support-v1.txt'), ('hqc', 'research/justifications/hqc-agreement-v1.txt'), ('security', RSA_NOTE), ('native', CAT_NOTE)]:
        bundle['evidence'].append({'id': 'explain-' + key, 'about': examples[key], 'relation': 'explains', 'scope': 'Read together with the exact application and its limitations; this link is not an independent review.', 'artifact': model.file_pin(note, root)})
    checked = f.validate(bundle, root)
    accepted = [c.digest(s) for s in bundle['statements'] if s['value']['kind'] == 'hypothesis']
    default = f.project(bundle, root=root)
    conditional = f.project(bundle, accepted=accepted, root=root)
    reviewed = f.project(bundle, accepted=accepted, reviewed_only=True, root=root)
    # Hypothetical review, isolated from the real empty registry.
    hqc_x = hqc_premises['hqc-finite-xof-transfer-v1']
    rejected = f.project(bundle, accepted=accepted, reviews=[{'sha256': c.digest(hqc_x), 'decision': 'refuted', 'reviewer': 'hypothetical scenario only', 'reference': 'Demonstrates dependency propagation; no actual refutation is asserted.'}], root=root)
    common = lambda p: sum(r['common_graph_eligible'] for r in p['routes'])
    native_count = lambda p: sum(r['native_view_eligible'] for r in p['routes'])
    summary = {'format': 'crucible-assumptions-draft-summary-v1', 'examples': examples,
               'statements': len(bundle['statements']), 'arguments': len(bundle['arguments']),
               'qualifying_kem_attack_points': sum(v['lane'] == 'kem-attack-upper' and v['numeric'] for v in checked['computed'].values()),
               'hqc_conditional_correctness_points': sum(s['value']['kind'] == 'correctness' and s['value']['target']['scheme'] == 'hqc' for s in bundle['statements']),
               'rsa_correctness_points': sum(s['value']['kind'] == 'correctness' and s['value']['target']['scheme'] == 'rsa-kem' for s in bundle['statements']),
               'rsa_idealized_reductions': sum(s['value']['kind'] == 'security-reduction' for s in bundle['statements']),
               'native_predictions': len(native['records']), 'native_experiments_per_prediction': 2,
               'default_common_points': common(default), 'conditional_common_points': common(conditional),
               'conditional_native_points': native_count(conditional), 'reviewed_common_points': common(reviewed),
               'hypothetical_hqc_withdrawal_removed_common_points': common(conditional)-common(rejected),
               'security_lower_bound_points': 0,
               'status': 'Draft supplied arguments and conditional projections; not deployed or independently accepted.'}
    return bundle, summary, {'projection-default.json': default, 'projection-conditional.json': conditional,
                             'projection-reviewed.json': reviewed, 'scenario-hqc-refuted.json': rejected}


def reader(bundle, summary):
    """A human reading document, generated from exact source-bound examples."""
    e = html.escape
    nodes = {r['id']: r for r in bundle['statements']}
    readings = {r['about']['id']: r for r in bundle['readings']}
    sections = []
    for key in ('attack', 'native', 'security', 'hqc', 'rsa_correctness'):
        s = nodes[summary['examples'][key]['id']]; reading = readings[s['id']]
        routes = [a for a in bundle['arguments'] if a['conclusion'] == f.ref(s)]
        premises = ''.join('<li>' + e(nodes[p['statement']['id']]['assertion']) + ' <em>(' + e(p['mode']) + ')</em></li>' for a in routes for p in a['premises']) or '<li>No additional assumed premise on this route.</li>'
        details = ''.join('<p><strong>' + label + '.</strong> ' + e(reading[field]) + '</p>' for label, field in [('Why it matters', 'why'), ('What is supported', 'known'), ('What remains open', 'uncertainty'), ('How to challenge it', 'challenge')])
        sections.append('<section id="' + key + '"><h2>' + e(reading['title']) + '</h2><p class="lead">' + e(reading['meaning']) + '</p>' + details + '<h3>Direct premises</h3><ul>' + premises + '</ul><details><summary>Exact statement and application</summary><pre>' + e(json.dumps({'statement': s, 'arguments': routes}, indent=2)) + '</pre></details></section>')
    template = '''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crucible — assumptions draft</title>
<style>
:root {color-scheme:light dark;font-family:system-ui,sans-serif;color:light-dark(#202b32,#e2e8ec);background:light-dark(#f8faf9,#172027)}
body {max-width:850px;margin:40px auto;padding:0 22px 70px;line-height:1.65}
h1,h2,h3 {line-height:1.25} h1 {font-size:2.1rem;max-width:650px} h2 {margin-top:0}
a {color:light-dark(#126b69,#88d8cf)} .eyebrow {letter-spacing:.09em;text-transform:uppercase;font-size:.8rem}
.lead {font-size:1.13rem} section {padding:32px 0;border-top:1px solid light-dark(#ccd8d8,#46565f)}
nav {display:flex;gap:14px;flex-wrap:wrap;margin:26px 0} pre {white-space:pre-wrap;overflow-wrap:anywhere;font-size:.82rem;line-height:1.5}
summary {cursor:pointer} .formula {font-family:ui-monospace,monospace;padding:18px 0;overflow-wrap:anywhere}
li {margin:8px 0} strong {font-weight:600}
</style>
<main><p class="eyebrow">Crucible · working draft · 30 October 2026</p>
<h1>Assumptions that can be read, reused and challenged</h1>
<p class="lead">One shared research formula, instantiated for attack estimates, scheme security and honest correctness.</p>
<p class="formula">Exact statement + scope → named premises → supplied argument → conclusion</p>
<p>A statement becomes an assumption when an argument uses it without a derivation. Another argument can prove that same statement. Notes explain or challenge either the statement or the argument; they do not automatically change its review status.</p>
<nav aria-label="Examples"><a href="#attack">KEM curve</a><a href="#native">CAT assumptions</a><a href="#security">Security reduction</a><a href="#hqc">Conditional correctness</a><a href="#rsa_correctness">Perfect correctness</a></nav>
<p>Without extra conjectures: <strong>__DEFAULT__</strong> common-graph points in this draft. Selecting the explicitly stated conjectures adds <strong>66</strong> HQC correctness points and enables <strong>__NATIVE__</strong> native decoding views. Independently accepted arguments: <strong>0</strong>. No numerical security lower bound is inferred.</p>
__SECTIONS__
<section><h2>What the software checks</h2><p>Exact references, source hashes, protocol and model scope, logical dependencies, finite quantities and missing premises. It does not prove prose mathematics. A new argument needs its own review; changing an explanation does not change the mathematical identity.</p><p>A hypothetical refutation of the shared HQC expansion premise removes all 66 dependent correctness routes and leaves unrelated results intact. This is a scenario test, not an actual refutation. Separate arguments for the same conclusion remain separate alternatives.</p><p><a href="../../docs/ASSUMPTIONS-DRAFT.txt">Authoring contract</a> · <a href="bundle.json">Machine-readable draft</a> · <a href="summary.json">Generated summary</a> · <a href="../../research/assumptions-draft/rsa-argument.txt">RSA argument</a> · <a href="../../research/assumptions-draft/cat-application.txt">CAT application</a></p></section>
</main></html>
'''
    return template.replace('__DEFAULT__', str(summary['default_common_points'])).replace('__NATIVE__', str(summary['conditional_native_points'])).replace('__SECTIONS__', '\n'.join(sections))


def outputs(root=c.ROOT):
    bundle, summary, projections = build(root)
    docs = {'bundle.json': bundle, 'summary.json': summary, **projections}
    result = {name: json.dumps(value, indent=2, sort_keys=True) + '\n' for name, value in docs.items()}
    result['reader.html'] = reader(bundle, summary)
    manifest = {'format': 'crucible-assumptions-draft-export-v1', 'bundle_sha256': c.digest(bundle),
                'sources': [model.file_pin(p, root) for p in [SOURCE_BUNDLE, NATIVE_SOURCE, RSA_NOTE, CAT_NOTE, 'crucible_security/research_formula.py', 'crucible_security/assumptions_draft.py']],
                'outputs': [{'path': name, 'sha256': hashlib.sha256(text.encode()).hexdigest()} for name, text in sorted(result.items())]}
    result['manifest.json'] = json.dumps(manifest, indent=2, sort_keys=True) + '\n'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=c.ROOT / 'reports/assumptions-draft')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result = outputs()
    if args.check:
        for name, text in result.items():
            if not (args.output / name).is_file() or (args.output / name).read_text() != text:
                raise ValueError('Draft output changed; rebuild: ' + name)
        print('Draft references, projections and generated files are consistent')
    else:
        args.output.mkdir(parents=True, exist_ok=True)
        for name, text in result.items():
            (args.output / name).write_text(text)
        print(result['summary.json'])


if __name__ == '__main__':
    main()
