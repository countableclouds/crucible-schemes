#!/usr/bin/env python3
"""Check every custom curve against the preserved reference and public proofs."""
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
from crucible_schemes.materialize import prepare
from crucible import ec_compressed as ref
from check_dh_native import Input, Buffer, Parameter, Config, inp, buf, value, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependency", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    dep = c.read(args.dependency)
    if sha(dep["library"]) != dep["library_sha256"]:
        raise ValueError("Dependency changed")
    source = ROOT / "implementations/ec_research_adapter.c"
    binary = args.output / "ec-check.dylib"
    command = ["cc", "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-fPIC",
               "-dynamiclib" if platform.system() == "Darwin" else "-shared", "-I", str(ROOT / "evaluation/kemkit"),
               *[y for x in dep["includes"] for y in ("-I", x)], str(source), dep["library"], "-o", str(binary)]
    subprocess.run(command, check=True)
    lib = C.CDLL(str(binary.resolve()))
    lib.ce_open.argtypes = [C.POINTER(Config), C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes = [C.c_void_p]
    lib.ec_keygen_fixed.argtypes = [C.c_void_p, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ec_encapsulate_fixed.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer), C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes = [C.c_void_p, Input, Input, C.POINTER(Buffer)]
    # Verify the exact ECPP/Lucas and curve-order certificates, not probable primes.
    ref.verify_artifact()
    definition = c.construction("dhkem-x25519", "curve-compressed-v2")
    results = []
    for config in definition["configurations"]:
        directory = args.output / config["id"]
        prepare(definition, config, directory)
        manifest = c.read(directory / "scheme.json")
        parameters = manifest["configurations"][0]["parameters"]
        ps = (Parameter * len(parameters))(*[Parameter(k.encode(), b"string", str(v).encode()) for k, v in sorted(parameters.items())])
        sizes = config["sizes"]
        native = Config(config["id"].encode(), ps, len(ps), (C.c_size_t * 4)(*[sizes[k] for k in ("public_key", "private_key", "ciphertext", "shared_secret")]))
        state = C.c_void_p()
        assert lib.ce_open(C.byref(native), C.byref(state)) == 0
        row = ref._profile(config["alias"])
        code = row["tier"]
        width = sizes["private_key"] - 1
        encode_secret = lambda x: bytes([code]) + x.to_bytes(width, "big")
        fixed = [(1, 2), (row["q"] - 1, row["q"] - 2),
                 (int.from_bytes(hashlib.sha256(b"Crucible EC recipient v1").digest(), "big") % (row["q"] - 1) + 1,
                  int.from_bytes(hashlib.sha256(b"Crucible EC sender v1").digest(), "big") % (row["q"] - 1) + 1)]
        try:
            for x, r in fixed:
                pk, sk, ct, ss, got = [buf(sizes[k]) for k in ("public_key", "private_key", "ciphertext", "shared_secret", "shared_secret")]
                expected_pk = ref._encode(row, ref._mul(row["p"], row["a"], tuple(row["g"]), x))
                expected_ct = ref._encode(row, ref._mul(row["p"], row["a"], tuple(row["g"]), r))
                expected_ss = ref.decapsulate(config["alias"], ref.PrivateKey(config["alias"], x), expected_ct)
                assert lib.ec_keygen_fixed(state, inp(encode_secret(x)), C.byref(pk), C.byref(sk)) == 0
                assert value(pk) == expected_pk and value(sk) == encode_secret(x)
                assert lib.ec_encapsulate_fixed(state, inp(expected_pk), inp(encode_secret(r)), C.byref(ct), C.byref(ss)) == 0
                assert value(ct) == expected_ct and value(ss) == expected_ss
                assert lib.ce_decapsulate(state, inp(value(sk)), inp(value(ct)), C.byref(got)) == 0 and value(got) == expected_ss
            bad_points = [b"", expected_pk[:-1], b"\x00" + expected_pk[1:], b"\x04" + expected_pk[1:],
                          b"\x02" + row["p"].to_bytes(sizes["public_key"] - 1, "big")]
            for coordinate in range(100):
                trial = b"\x02" + coordinate.to_bytes(sizes["public_key"] - 1, "big")
                try:
                    ref._decode(row, trial)
                except ValueError:
                    bad_points.append(trial)
                    break
            for bad in bad_points:
                try:
                    ref._decode(row, bad)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Malformed-point fixture is valid")
                assert lib.ec_encapsulate_fixed(state, inp(bad), inp(encode_secret(1)), C.byref(ct), C.byref(ss)) == 1
                assert lib.ce_decapsulate(state, inp(encode_secret(1)), inp(bad), C.byref(got)) == 1
            bad_secrets = [encode_secret(0), encode_secret(row["q"]), bytes([code % 50 + 1]) + encode_secret(1)[1:], encode_secret(1)[:-1]]
            for bad in bad_secrets:
                assert lib.ce_decapsulate(state, inp(bad), inp(expected_ct), C.byref(got)) == 1
            small = buf(31)
            assert lib.ce_decapsulate(state, inp(encode_secret(1)), inp(expected_ct), C.byref(small)) == 2
            results.append({"configuration": config["id"], "status": "passed", "fixed_cases": len(fixed),
                            "malformed_point_cases": len(bad_points) * 2, "malformed_private_key_cases": len(bad_secrets), "capacity_cases": 1})
        finally:
            lib.ce_close(state)
    record = {"format": "crucible-differential-conformance-v1", "construction": "dhkem-x25519/curve-compressed-v2",
              "adapter_sha256": sha(source), "checker_sha256": sha(__file__), "reference_sha256": sha(ref.__file__),
              "parameter_proofs_sha256": sha(ref.PARAMETERS), "library_sha256": dep["library_sha256"],
              "binary_sha256": sha(binary), "command": command, "results": results,
              "scope": "All 50 public curve proof chains; three fixed exchanges and malformed input tests per curve; not exhaustive implementation correctness or a side-channel audit"}
    (args.output / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed_configurations": len(results), "record": str(args.output / "record.json")}))


if __name__ == "__main__":
    main()
