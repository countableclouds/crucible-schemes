#!/usr/bin/env python3
"""Check all RSA research configurations, including full private certificates."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "upstream"), str(ROOT / "scripts")]
from crucible_schemes import catalogue as c
from crucible_schemes.codecs import rsa_certificate_bits, rsa_private_bytes
from crucible import rsa_v4 as ref
from check_dh_native import Input, Buffer, Parameter, Config, inp, buf, value, sha


def decode_private(bits, data):
    width = (bits + 7) // 8
    assert len(data) == rsa_private_bytes(bits)
    d = int.from_bytes(data[:width], "big")
    offset = width
    certificates = []
    for first in ((bits + 1) // 2, bits // 2):
        values = []
        for k in rsa_certificate_bits(first):
            size = (k + 7) // 8
            n = int.from_bytes(data[offset:offset + size], "big")
            assert n.bit_length() == k
            values.append(n); offset += size
        child = ref.PrimeCertificate(values.pop())
        for n in reversed(values):
            multiplier, remainder = divmod(n - 1, 2 * child.value)
            assert remainder == 0
            child = ref.PrimeCertificate(n, child, multiplier)
        ref._validate_prime_certificate(child)
        certificates.append(child)
    p, q = certificates
    return ref.PrivateKey(p.value, q.value, d, p, q)


def encode_private(bits, private):
    result = private.d.to_bytes((bits + 7) // 8, "big")
    for first, cert in (((bits + 1) // 2, private.p_certificate), (bits // 2, private.q_certificate)):
        for k in rsa_certificate_bits(first):
            result += cert.value.to_bytes((k + 7) // 8, "big")
            cert = cert.factor
        assert cert is None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    dep = c.read(args.dependency)
    if sha(dep["library"]) != dep["library_sha256"]:
        raise ValueError("Dependency changed")
    source = ROOT / "implementations/rsa_research_adapter.c"
    binary = args.output / "rsa-check.dylib"
    command = ["cc", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-fPIC",
               "-dynamiclib" if platform.system() == "Darwin" else "-shared", "-I", str(ROOT / "evaluation/kemkit"),
               *[y for x in dep["includes"] for y in ("-I", x)], str(source), dep["library"], "-o", str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.ce_keygen.argtypes = [C.c_void_p, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.rsa_encapsulate_fixed.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    results = []
    for config in c.construction("rsa-kem", "4")["configurations"]:
        bits, profile = config["parameters"]["modulus_bits"], config["parameters"]["transcript_profile"]
        width = (bits + 7) // 8; sizes = config["sizes"]
        ps = (Parameter * 2)(Parameter(b"modulus_bits", b"integer", str(bits).encode()),
                            Parameter(b"transcript_profile", b"string", profile.encode()))
        native = Config(config["id"].encode(), ps, 2, (C.c_size_t * 4)(*[sizes[key] for key in ("public_key", "private_key", "ciphertext", "shared_secret")]))
        state = C.c_void_p()
        assert lib.ce_open(C.byref(native), C.byref(state)) == 0
        try:
            for case in range(2):
                pk, sk, ct, ss, got = [buf(sizes[key]) for key in ("public_key", "private_key", "ciphertext", "shared_secret", "shared_secret")]
                if case == 0:
                    assert lib.ce_keygen(state, C.byref(pk), C.byref(sk)) == 0
                    public, serialized = value(pk), value(sk)
                    private = decode_private(bits, serialized)
                    assert encode_private(bits, private) == serialized
                else:
                    public, private = ref.keygen(profile)
                    serialized = encode_private(bits, private)
                modulus = private.p * private.q
                assert public == modulus.to_bytes(width, "big") + b"\x01\x00\x01"
                values = [0, 1, private.p, private.q, modulus - 1,
                          int.from_bytes(hashlib.shake_256(config["id"].encode()).digest(width), "big") % modulus]
                for z in values:
                    expected_ct = pow(z, 65537, modulus).to_bytes(width, "big")
                    expected_ss = ref._kdf(ref._profile(profile), public, expected_ct, z)
                    assert lib.rsa_encapsulate_fixed(state, inp(public), inp(z.to_bytes(width, "big")), C.byref(ct), C.byref(ss)) == 0
                    assert value(ct) == expected_ct and value(ss) == expected_ss
                    assert ref.decapsulate(profile, private, expected_ct) == expected_ss
                    assert lib.ce_decapsulate(state, inp(serialized), inp(expected_ct), C.byref(got)) == 0
                    assert value(got) == expected_ss
                bad_keys = [bytes(width) + serialized[width:], serialized[:-1], serialized + b"\0"]
                offset = width
                for first in ((bits + 1) // 2, bits // 2):
                    for k in rsa_certificate_bits(first):
                        size = (k + 7) // 8
                        bad = bytearray(serialized); bad[offset:offset + size] = bytes(size)
                        bad_keys.append(bytes(bad)); offset += size
                for bad in bad_keys:
                    assert lib.ce_decapsulate(state, inp(bad), inp(expected_ct), C.byref(got)) == 1
                for bad in (expected_ct[:-1], modulus.to_bytes(width, "big")):
                    assert lib.ce_decapsulate(state, inp(serialized), inp(bad), C.byref(got)) == 1
                for bad in (public[:-1], public[:-1] + b"\x03", bytes(width) + public[-3:]):
                    assert lib.rsa_encapsulate_fixed(state, inp(bad), inp(bytes(width)), C.byref(ct), C.byref(ss)) == 1
                tiny = buf(31)
                assert lib.ce_decapsulate(state, inp(serialized), inp(expected_ct), C.byref(tiny)) == 2
                assert lib.rsa_encapsulate_fixed(state, inp(public), inp(modulus.to_bytes(width, "big")), C.byref(ct), C.byref(ss)) == 1
            results.append({"configuration": config["id"], "status": "passed", "independent_keys": 2,
                            "fixed_encapsulation_cases": 12, "nonunit_cases": 6,
                            "invalid_private_cases": 2 * len(bad_keys), "invalid_public_ciphertext_cases": 12, "capacity_cases": 2})
            print(json.dumps({"bits": bits, "status": "passed"}), flush=True)
        finally:
            lib.ce_close(state)
    record = {"format": "crucible-differential-conformance-v1", "construction": "rsa-kem/4",
              "adapter_sha256": sha(source), "checker_sha256": sha(__file__), "reference_sha256": sha(ref.__file__),
              "codec_sha256": sha(ROOT / "crucible_schemes/codecs.py"), "library_sha256": dep["library_sha256"],
              "binary_sha256": sha(binary), "command": command, "results": results,
              "scope": "Bidirectional private-key import, exact primality-certificate checks, fixed representative boundary cases and malformed inputs; not exhaustive correctness or side-channel audit"}
    (args.output / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
