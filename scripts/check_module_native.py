#!/usr/bin/env python3
"""Check all module research degrees and the published endpoint with fixed coins."""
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
from crucible import module_compressed_v4_core as ref
from check_dh_native import Input, Buffer, Parameter, Config, inp, buf, value, sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dependency", type=Path, required=True)
    p.add_argument("--oqs-dependency", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    dep, oqs = c.read(args.dependency), c.read(args.oqs_dependency)
    if sha(dep["library"]) != dep["library_sha256"] or sha(oqs["library"]) != oqs["library_sha256"]:
        raise ValueError("Dependency changed")
    source = ROOT / "implementations/module_research_adapter.c"
    bridge = args.output / "oqs_bridge.c"
    bridge.write_text('''#include <oqs/oqs.h>
int published_keygen(unsigned char *pk, unsigned char *sk, const unsigned char *seed) {
    OQS_init(); return OQS_KEM_ml_kem_512_keypair_derand(pk, sk, seed);
}
int published_encaps(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *seed) {
    return OQS_KEM_ml_kem_512_encaps_derand(ct, ss, pk, seed);
}
''')
    binary = args.output / "module-check.dylib"
    command = ["cc", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-fPIC",
               "-dynamiclib" if platform.system() == "Darwin" else "-shared", "-I", str(ROOT / "evaluation/kemkit"),
               *[y for x in [*dep["includes"], oqs["include"]] for y in ("-I", x)],
               str(source), str(bridge), oqs["library"], dep["library"], "-o", str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.module_keygen_fixed.argtypes = [C.c_void_p, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.module_encapsulate_fixed.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    ptr = C.POINTER(C.c_ubyte)
    lib.published_keygen.argtypes = [ptr, ptr, ptr]
    lib.published_encaps.argtypes = [ptr, ptr, ptr, ptr]
    results = []
    for config in c.construction("ml-kem", "compressed-research-v4")["configurations"]:
        n = config["parameters"]["n"]
        params = ref.Parameters(n, 2, 3)
        sizes = config["sizes"]
        ps = (Parameter * 2)(Parameter(b"n", b"integer", str(n).encode()), Parameter(b"rank", b"integer", b"2"))
        native = Config(config["id"].encode(), ps, 2, (C.c_size_t * 4)(*[sizes[key] for key in ("public_key", "private_key", "ciphertext", "shared_secret")]))
        state = C.c_void_p()
        assert lib.ce_open(C.byref(native), C.byref(state)) == 0
        try:
            for case in range(5):
                coins = bytes(64) if case == 0 else bytes([255]) * 64 if case == 1 else hashlib.shake_256(b"Crucible module keygen v1" + bytes([case])).digest(64)
                message = bytes(n // 8) if case == 0 else bytes([255]) * (n // 8) if case == 1 else hashlib.shake_256(b"Crucible module encaps v1" + bytes([case])).digest(n // 8)
                expected_pk, expected_sk = ref.keygen_internal(params, coins[:32], coins[32:])
                expected_ct, expected_ss = ref.encapsulate_internal(params, expected_pk, message)
                expected_dec = ref.decapsulate(params, expected_sk, expected_ct)
                pk, sk, ct, ss, got = [buf(sizes[key]) for key in ("public_key", "private_key", "ciphertext", "shared_secret", "shared_secret")]
                assert lib.module_keygen_fixed(state, inp(coins), C.byref(pk), C.byref(sk)) == 0
                assert value(pk) == expected_pk and value(sk) == expected_sk
                assert lib.module_encapsulate_fixed(state, inp(expected_pk), inp(message), C.byref(ct), C.byref(ss)) == 0
                assert value(ct) == expected_ct and value(ss) == expected_ss
                assert lib.ce_decapsulate(state, inp(expected_sk), inp(expected_ct), C.byref(got)) == 0
                assert value(got) == expected_dec == expected_ss
                if n == 256:
                    seed = inp(coins)
                    assert lib.published_keygen(pk.data, sk.data, seed.data) == 0
                    assert value(pk) == expected_pk and value(sk) == expected_sk
                    fixed_message = inp(message)
                    assert lib.published_encaps(ct.data, ss.data, pk.data, fixed_message.data) == 0
                    assert value(ct) == expected_ct and value(ss) == expected_ss
                for position in (0, len(expected_ct) - 1):
                    bad = bytearray(expected_ct); bad[position] ^= 1; bad = bytes(bad)
                    wanted = ref.decapsulate(params, expected_sk, bad)
                    assert lib.ce_decapsulate(state, inp(expected_sk), inp(bad), C.byref(got)) == 0 and value(got) == wanted
                bad_pk = bytearray(expected_pk); bad_pk[0] = 255; bad_pk[1] |= 15
                try:
                    ref.validate_public_key(params, bytes(bad_pk))
                except ValueError:
                    pass
                else:
                    raise AssertionError("Expected noncanonical public key")
                assert lib.module_encapsulate_fixed(state, inp(bytes(bad_pk)), inp(message), C.byref(ct), C.byref(ss)) == 1
                bad_sk = bytearray(expected_sk); bad_sk[-64] ^= 1
                assert lib.ce_decapsulate(state, inp(bytes(bad_sk)), inp(expected_ct), C.byref(got)) == 1
                assert lib.ce_decapsulate(state, inp(expected_sk), inp(expected_ct[:-1]), C.byref(got)) == 1
                tiny = buf(31)
                assert lib.ce_decapsulate(state, inp(expected_sk), inp(expected_ct), C.byref(tiny)) == 2
                # Reference total decoding of a noncanonical secret polynomial is
                # preserved; decapsulation does not invent a new rejection rule.
                changed_sk = bytearray(expected_sk); changed_sk[0] = 255; changed_sk[1] |= 15
                wanted = ref.decapsulate(params, bytes(changed_sk), expected_ct)
                assert lib.ce_decapsulate(state, inp(bytes(changed_sk)), inp(expected_ct), C.byref(got)) == 0 and value(got) == wanted
            results.append({"configuration": config["id"], "status": "passed", "fixed_cases": 5,
                            "independent_published_endpoint_cases": 5 if n == 256 else 0,
                            "implicit_rejection_cases": 10, "noncanonical_secret_polynomial_cases": 5,
                            "invalid_input_cases": 15, "capacity_cases": 5})
        finally:
            lib.ce_close(state)
    record = {"format": "crucible-differential-conformance-v1", "construction": "ml-kem/compressed-research-v4",
              "adapter_sha256": sha(source), "checker_sha256": sha(__file__), "reference_sha256": sha(ref.__file__),
              "openssl_library_sha256": dep["library_sha256"], "oqs_library_sha256": oqs["library_sha256"],
              "binary_sha256": sha(binary), "bridge_sha256": sha(bridge), "command": command, "results": results,
              "scope": "Five deterministic byte-for-byte cases per degree, independent pinned liboqs comparison at n=256, malformed input checks; not exhaustive correctness or side-channel audit"}
    (args.output / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed_configurations": len(results), "record": str(args.output / "record.json")}))


if __name__ == "__main__":
    main()
