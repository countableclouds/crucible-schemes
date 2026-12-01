#!/usr/bin/env python3
"""Independent native RSA-v5 byte checks; generated private keys are not saved."""
import argparse
import ctypes as C
import hashlib
import json
import math
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'scripts')]
from check_dh_native import Input, Buffer, Parameter, Config, inp, buf, value, sha


def private_bytes(bits, p, q, d):
    return (d.to_bytes((bits + 7) // 8, 'big') + p.to_bytes(((bits + 1) // 2 + 7) // 8, 'big')
            + q.to_bytes((bits // 2 + 7) // 8, 'big'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dependency', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    dependency = json.loads(args.dependency.read_text())
    assert sha(dependency['library']) == dependency['library_sha256']
    source = ROOT / 'implementations/rsa_v5_adapter.c'
    binary = args.output / ('rsa-check.dylib' if platform.system() == 'Darwin' else 'rsa-check.so')
    command = ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-fPIC', '-DRSA_V5_TESTING',
               '-dynamiclib' if platform.system() == 'Darwin' else '-shared',
               '-I', str(ROOT / 'evaluation/kemkit'),
               *[v for p in dependency['includes'] for v in ('-I', p)],
               str(source), dependency['library'], '-o', str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.ce_keygen.argtypes = [C.c_void_p, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.rsa_v5_encapsulate_fixed.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    lib.rsa_v5_test_prime.argtypes = [C.c_void_p, Input]
    archive = ROOT / 'research/proposals/rsa-kem-v5'
    manifests = json.loads((archive / 'manifests.json').read_text())
    saved = json.loads((archive / 'evidence/conformance.json').read_text())['public_test_keys']
    fixture_path = archive / 'source/tests/fixtures/rfc9690-rsa-kem.json'
    fixture = json.loads(fixture_path.read_text())
    results = []
    prime_checks = 0

    def open_state(bits):
        width, pw, qw = (bits + 7) // 8, ((bits + 1) // 2 + 7) // 8, (bits // 2 + 7) // 8
        parameters = (Parameter * 1)(Parameter(b'modulus_bits', b'integer', str(bits).encode()))
        config = Config(b'public-conformance-input', parameters, 1, (C.c_size_t * 4)(width + 3, width + pw + qw, width, 32))
        state = C.c_void_p()
        assert lib.ce_open(C.byref(config), C.byref(state)) == 0
        return state, width, pw, qw

    for manifest, public_fixture in zip(manifests, saved):
        stage, bits = manifest['instance_size'], manifest['parameter_bits']
        assert public_fixture['stage'] == stage
        state, width, pw, qw = open_state(bits)
        rejections = cases = 0
        try:
            if stage == 1:
                for n in range(10000):
                    exact = n >= 2 and all(n % d for d in range(2, math.isqrt(n) + 1))
                    assert lib.rsa_v5_test_prime(state, inp(n.to_bytes(max(1, (n.bit_length() + 7) // 8), 'big'))) == exact
                    prime_checks += 1
                for n, expected in [(3215031751, 0), (4294967291, 1), (4294967297, 0),
                                    (341550071728321, 0), ((1 << 61) - 1, 1), ((1 << 127) - 1, 1)]:
                    assert lib.rsa_v5_test_prime(state, inp(n.to_bytes((n.bit_length() + 7) // 8, 'big'))) == expected
                    prime_checks += 1
            for generated in (False, True):
                pk, sk, ct, ss, recovered = [buf(n) for n in (width + 3, width + pw + qw, width, 32, 32)]
                if generated:
                    assert lib.ce_keygen(state, C.byref(pk), C.byref(sk)) == 0
                    serialized = value(sk)
                    d = int.from_bytes(serialized[:width], 'big')
                    p = int.from_bytes(serialized[width:width + pw], 'big')
                    q = int.from_bytes(serialized[width + pw:], 'big')
                    public = value(pk)
                else:
                    p, q, d = (int(public_fixture[k], 16) for k in ('p', 'q', 'd'))
                    serialized = private_bytes(bits, p, q, d)
                    public = (p * q).to_bytes(width, 'big') + b'\x01\x00\x01'
                n = p * q
                assert (p.bit_length(), q.bit_length(), n.bit_length()) == ((bits + 1) // 2, bits // 2, bits)
                assert p != q and p % 2 and q % 2 and 65537 * d % math.lcm(p - 1, q - 1) == 1
                assert public == n.to_bytes(width, 'big') + b'\x01\x00\x01'
                assert serialized == private_bytes(bits, p, q, d)
                representative = int.from_bytes(hashlib.shake_256(str(stage).encode()).digest(width), 'big') % n
                for z in (0, 1, p, q, n - 1, representative):
                    encoded = z.to_bytes(width, 'big')
                    expected_ct = pow(z, 65537, n).to_bytes(width, 'big')
                    expected_ss = hashlib.sha256(b'\0\0\0\1' + encoded).digest()
                    assert pow(int.from_bytes(expected_ct, 'big'), d, n) == z
                    assert lib.rsa_v5_encapsulate_fixed(state, inp(public), inp(encoded), C.byref(ct), C.byref(ss)) == 0
                    assert value(ct) == expected_ct and value(ss) == expected_ss
                    assert lib.ce_decapsulate(state, inp(serialized), inp(expected_ct), C.byref(recovered)) == 0
                    assert value(recovered) == expected_ss
                    cases += 1
                for bad in (serialized[:-1], serialized + b'\0', bytes(width) + serialized[width:],
                            serialized[:width] + bytes(pw) + serialized[width + pw:],
                            serialized[:width + pw] + bytes(qw)):
                    assert lib.ce_decapsulate(state, inp(bad), inp(expected_ct), C.byref(recovered)) == 1
                    rejections += 1
                for bad in (expected_ct[:-1], expected_ct + b'\0', n.to_bytes(width, 'big')):
                    assert lib.ce_decapsulate(state, inp(serialized), inp(bad), C.byref(recovered)) == 1
                    rejections += 1
                for bad in (public[:-1], public + b'\0', public[:-1] + b'\x03', bytes(width) + public[-3:]):
                    assert lib.rsa_v5_encapsulate_fixed(state, inp(bad), inp(bytes(width)), C.byref(ct), C.byref(ss)) == 1
                    rejections += 1
                assert lib.rsa_v5_encapsulate_fixed(state, inp(public), inp(n.to_bytes(width, 'big')), C.byref(ct), C.byref(ss)) == 1
                tiny = buf(31)
                assert lib.ce_decapsulate(state, inp(serialized), inp(expected_ct), C.byref(tiny)) == 2
                assert lib.rsa_v5_encapsulate_fixed(state, inp(public), inp(bytes(width)), C.byref(ct), C.byref(tiny)) == 2
                rejections += 3
            results.append({'stage': stage, 'modulus_bits': bits, 'status': 'passed',
                            'fixed_encapsulation_cases': cases, 'rejection_cases': rejections,
                            'fresh_native_keys': 1, 'archived_public_test_keys': 1})
        finally:
            lib.ce_close(state)
    n, p, q, d, z = (int(fixture[k], 16) for k in ('n', 'p', 'q', 'd', 'z'))
    state, width, _, _ = open_state(n.bit_length())
    try:
        ct, ss, recovered = buf(width), buf(32), buf(32)
        public = n.to_bytes(width, 'big') + b'\x01\x00\x01'
        assert lib.rsa_v5_encapsulate_fixed(state, inp(public), inp(z.to_bytes(width, 'big')), C.byref(ct), C.byref(ss)) == 0
        assert value(ct).hex() == fixture['ciphertext']
        assert value(ss)[:16].hex() == fixture['shared_secret_16']
        assert lib.ce_decapsulate(state, inp(private_bytes(n.bit_length(), p, q, d)), inp(value(ct)), C.byref(recovered)) == 0
        assert value(recovered) == value(ss)
    finally:
        lib.ce_close(state)
    record = {'format': 'crucible-rsa-v5-native-conformance-v1', 'construction': 'rsa-kem/5',
              'adapter_sha256': sha(source), 'checker_sha256': sha(__file__),
              'library_sha256': dependency['library_sha256'], 'binary_sha256': sha(binary), 'command': command,
              'input_sha256': {str(p.relative_to(ROOT)): sha(p) for p in
                              (archive / 'manifests.json', archive / 'evidence/conformance.json', fixture_path)},
              'profiles': results, 'prime_screen_cases': prime_checks, 'rfc9690_appendix_d': 'passed',
              'scope': 'Independent Python integer/SHA256 oracle, archived public vectors, fresh native keys, malformed inputs and exact small-primality checks; not exhaustive correctness, distribution certification or side-channel review.'}
    (args.output / 'record.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'passed_profiles': len(results), 'fixed_cases': sum(r['fixed_encapsulation_cases'] for r in results),
                      'prime_screen_cases': prime_checks, 'record': str(args.output / 'record.json')}))


if __name__ == '__main__':
    main()
