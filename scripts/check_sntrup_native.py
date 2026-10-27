#!/usr/bin/env python3
"""Check native sntrup research arithmetic against the separate Python oracle."""
import argparse
import ctypes as C
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "upstream"), str(ROOT / "scripts")]
from crucible_schemes import catalogue as c
from crucible import ntru_reference as ref
from check_dh_native import Input, Buffer, Config, inp, buf, value, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    dep = c.read(args.dependency)
    if sha(dep["libraries"][0]) != dep["library_sha256"] or sha(dep["libraries"][1]) != dep["base_library_sha256"]:
        raise ValueError("Dependency changed")
    source = ROOT / "implementations/sntrup_research_adapter.c"
    binary = args.output / "sntrup-check.dylib"
    command = ["cc", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-fPIC",
               "-dynamiclib" if platform.system() == "Darwin" else "-shared", "-I", str(ROOT / "evaluation/kemkit"),
               *[y for x in dep["includes"] for y in ("-I", x)], str(source), *dep["libraries"], "-o", str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.ce_keygen.argtypes = [C.c_void_p, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_encapsulate.argtypes = [C.c_void_p, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    ptr = C.POINTER(C.c_ubyte)
    lib.ntru_hide_fixed.argtypes = [ptr, ptr, ptr, ptr, C.c_size_t]
    lib.ntru_sample_short.argtypes = [ptr]
    results = []
    for config in c.construction("sntrup", "3")["configurations"]:
        sizes = config["sizes"]
        p, q, w = (config["parameters"][key] for key in ("p", "q", "w"))
        small = (p + 3) // 4
        native = Config(config["id"].encode(), None, 0, (C.c_size_t * 4)(*[sizes[key] for key in ("public_key", "private_key", "ciphertext", "shared_secret")]))
        state = C.c_void_p()
        assert lib.ce_open(C.byref(native), C.byref(state)) == 0
        try:
            for trial in range(3):
                pk, sk, ct, ss, got = [buf(sizes[key]) for key in ("public_key", "private_key", "ciphertext", "shared_secret", "shared_secret")]
                assert lib.ce_keygen(state, C.byref(pk), C.byref(sk)) == 0
                raw_pk, raw_sk = value(pk), value(sk)
                assert raw_sk[2 * small:2 * small + sizes["public_key"]] == raw_pk
                assert raw_sk[-32:] == ref.hash_prefix(4, raw_pk)
                f, ginv = ref.small_decode(raw_sk[:small], p), ref.small_decode(raw_sk[small:2 * small], p)
                h = [x - (q - 1) // 2 for x in ref.decode(raw_pk, [q] * p)]
                g = ref.multiply([3 * x for x in f], h, q)
                assert all(x in (-1, 0, 1) for x in f + g + ginv)
                assert sum(x != 0 for x in f) == w
                assert ref.multiply(g, ginv, 3) == [1] + [0] * (p - 1)
                assert lib.ce_encapsulate(state, inp(raw_pk), C.byref(ct), C.byref(ss)) == 0
                assert ref.decapsulate(p, q, w, raw_sk, value(ct)) == value(ss)
                assert lib.ce_decapsulate(state, inp(raw_sk), inp(value(ct)), C.byref(got)) == 0 and value(got) == value(ss)
                for position in (0, sizes["ciphertext"] - 1):
                    bad = bytearray(value(ct)); bad[position] ^= 1; bad = bytes(bad)
                    expected = ref.decapsulate(p, q, w, raw_sk, bad)
                    assert lib.ce_decapsulate(state, inp(raw_sk), inp(bad), C.byref(got)) == 0 and value(got) == expected
                for vector in ([1] * w + [0] * (p - w), [0] * (p - w) + [(-1 if i % 2 else 1) for i in range(w)]):
                    encoded = inp(ref.small_encode(vector))
                    assert lib.ntru_hide_fixed(ct.data, ss.data, pk.data, encoded.data, small) == 1
                    ct.length, ss.length = sizes["ciphertext"], 32
                    expected_ct, expected_ss = ref.hide(p, q, w, raw_pk, vector)
                    assert value(ct) == expected_ct and value(ss) == expected_ss
                assert lib.ce_decapsulate(state, inp(raw_sk[:-1]), inp(value(ct)), C.byref(got)) == 1
                assert lib.ce_encapsulate(state, inp(raw_pk[:-1]), C.byref(ct), C.byref(ss)) == 1
                tiny = buf(31)
                assert lib.ce_decapsulate(state, inp(raw_sk), inp(value(ct)), C.byref(tiny)) == 2
            for _ in range(10):
                encoded = buf(small); lib.ntru_sample_short(encoded.data); encoded.length = small
                sample = ref.small_decode(value(encoded), p)
                assert all(x in (-1, 0, 1) for x in sample) and sum(x != 0 for x in sample) == w
            results.append({"configuration": config["id"], "status": "passed", "fresh_keys_checked": 3,
                            "fixed_encapsulation_cases": 6, "implicit_rejection_cases": 6,
                            "length_rejection_cases": 6, "capacity_cases": 3, "sampler_support_checks": 10})
        finally:
            lib.ce_close(state)
    record = {"format": "crucible-differential-conformance-v1", "construction": "sntrup/3",
              "adapter_sha256": sha(source), "checker_sha256": sha(__file__), "reference_sha256": sha(ref.__file__),
              "adapted_core_sha256": dep["adapted_core_sha256"], "dependency_sha256": sha(args.dependency),
              "binary_sha256": sha(binary), "command": command, "results": results,
              "scope": "Separate Python ring arithmetic/encoding/decryption oracle; exact source hash matches archived uniform-sampler core. Finite checks are not a distribution proof, exhaustive correctness or side-channel audit."}
    (args.output / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed_configurations": len(results), "record": str(args.output / "record.json")}))


if __name__ == "__main__":
    main()
