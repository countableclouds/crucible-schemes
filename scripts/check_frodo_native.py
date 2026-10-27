#!/usr/bin/env python3
"""Compare one native Frodo tuple with the preserved Python specification.

Only public deterministic test coins are used here. Benchmark entrypoints retain
the system RNG; this checker injects a byte stream into its separate test process.
"""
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
from crucible import lattice_frodo_v3 as ref
from check_dh_native import Input, Buffer, Config, inp, buf, value, sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dependency", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    dep = c.read(a.dependency)
    config = c.select(c.construction("frodokem", "anchor-research-v3"), configuration=dep["configuration"])
    if sha(dep["libraries"][0]) != dep["library_sha256"] or sha(dep["libraries"][1]) != dep["base_library_sha256"]:
        raise ValueError("Dependency changed")
    a.output.mkdir(parents=True, exist_ok=False)
    source = ROOT / "implementations/frodo_research_adapter.c"
    binary = a.output / "frodo-check.dylib"
    command = ["cc", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-fPIC",
               "-dynamiclib" if platform.system() == "Darwin" else "-shared",
               "-I", str(ROOT / "evaluation/kemkit"),
               *[y for x in dep["includes"] for y in ("-I", x)],
               str(source), *dep["libraries"], "-o", str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.ce_keygen.argtypes = [C.c_void_p, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_encapsulate.argtypes = [C.c_void_p, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    callback_type = C.CFUNCTYPE(None, C.POINTER(C.c_ubyte), C.c_size_t)
    lib.OQS_randombytes_custom_algorithm.argtypes = [callback_type]
    stream = b""
    consumed = 0
    failures = []

    @callback_type
    def randombytes(dst, length):
        nonlocal consumed
        part = stream[consumed:consumed + length]
        if len(part) != length:
            failures.append("Randomness request exceeded fixed test coins")
            part = bytes(length)
        C.memmove(dst, part, length)
        consumed += length

    def coins(raw):
        nonlocal stream, consumed
        stream, consumed = raw, 0

    sizes = config["sizes"]
    native = Config(config["id"].encode(), None, 0,
                    (C.c_size_t * 4)(*[sizes[k] for k in ("public_key", "private_key", "ciphertext", "shared_secret")]))
    state = C.c_void_p()
    assert lib.ce_open(C.byref(native), C.byref(state)) == 0
    lib.OQS_randombytes_custom_algorithm(randombytes)
    results = []
    try:
        cases = [("zero", bytes(64), bytes(48)), ("ones", bytes([255]) * 64, bytes([255]) * 48),
                 ("shake-test-v1", hashlib.shake_256(b"Crucible Frodo keygen test v1").digest(64),
                  hashlib.shake_256(b"Crucible Frodo encaps test v1").digest(48))]
        for name, kg_coins, enc_coins in cases:
            n = config["parameters"]["n"]
            expected_pk, expected_sk = ref.keygen_dimension(n, kg_coins)
            expected_ct, expected_ss = ref.encapsulate_dimension(n, expected_pk, enc_coins)
            expected_dec = ref.decapsulate_dimension(n, expected_sk, expected_ct)
            pk, sk, ct, ss, got = [buf(sizes[k]) for k in ("public_key", "private_key", "ciphertext", "shared_secret", "shared_secret")]
            coins(kg_coins)
            assert lib.ce_keygen(state, C.byref(pk), C.byref(sk)) == 0
            assert not failures and consumed == len(kg_coins)
            assert value(pk) == expected_pk and value(sk) == expected_sk.value
            coins(enc_coins)
            assert lib.ce_encapsulate(state, inp(expected_pk), C.byref(ct), C.byref(ss)) == 0
            assert not failures and consumed == len(enc_coins)
            assert value(ct) == expected_ct and value(ss) == expected_ss
            assert lib.ce_decapsulate(state, inp(expected_sk.value), inp(expected_ct), C.byref(got)) == 0
            assert value(got) == expected_dec
            for position in (0, len(expected_ct) - 1):
                changed = bytearray(expected_ct)
                changed[position] ^= 1
                changed = bytes(changed)
                rejected = ref.decapsulate_dimension(n, expected_sk, changed)
                assert lib.ce_decapsulate(state, inp(expected_sk.value), inp(changed), C.byref(got)) == 0
                assert value(got) == rejected
            bad_sk = expected_sk.value[:-1] + bytes([expected_sk.value[-1] ^ 1])
            try:
                ref.decapsulate_dimension(n, ref.PrivateKey(bad_sk), expected_ct)
            except ValueError:
                pass
            else:
                raise AssertionError("Reference should reject inconsistent private key")
            assert lib.ce_decapsulate(state, inp(bad_sk), inp(expected_ct), C.byref(got)) == 1
            assert lib.ce_decapsulate(state, inp(expected_sk.value), inp(expected_ct[:-1]), C.byref(got)) == 1
            assert lib.ce_encapsulate(state, inp(expected_pk[:-1]), C.byref(ct), C.byref(ss)) == 1
            small = buf(sizes["shared_secret"] - 1)
            assert lib.ce_decapsulate(state, inp(expected_sk.value), inp(expected_ct), C.byref(small)) == 2
            results.append({"case": name, "status": "passed", "honest_agreement": expected_dec == expected_ss,
                            "implicit_rejection_cases": 2, "invalid_input_cases": 3, "capacity_cases": 1,
                            "public_test_vector_sha256": hashlib.sha256(expected_pk + expected_sk.value + expected_ct + expected_ss).hexdigest()})
    finally:
        lib.ce_close(state)
    record = {"format": "crucible-differential-conformance-v1", "construction": "frodokem/anchor-research-v3",
              "configuration": config["id"], "parameters": config["parameters"],
              "adapter_sha256": sha(source), "reference_sha256": sha(ref.__file__), "checker_sha256": sha(__file__),
              "binary_sha256": sha(binary), "dependency_sha256": sha(a.dependency), "command": command,
              "results": results, "scope": "Three fixed byte-for-byte cases and rejection/capacity checks; not exhaustive correctness, a failure-probability bound or a side-channel audit"}
    (a.output / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"configuration": config["id"], "fixed_cases": len(results), "record": str(a.output / "record.json")}))


if __name__ == "__main__":
    main()
