#!/usr/bin/env python3
"""Deterministic import of the archived catalogue; does not execute its code.

Existing definitions are overwritten only with --replace-generated. Hand-edited
new constructions should use the author template instead of this import script.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c
from crucible_schemes.codecs import rsa_private_bytes, RSA_PRIVATE_CODEC


def write(path, value, replace):
    with path.open("w" if replace else "x") as f:
        json.dump(value, f, indent=2, sort_keys=True); f.write("\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--replace-generated", action="store_true"); args = p.parse_args()
    constants = c.read(ROOT/"upstream/oqs-size-constants.json")["constants"]
    count = 0
    for item in c.read(ROOT/"catalogue.json")["packages"]:
        family = c.family(item["id"])
        for release in family["constructions"]:
            scheme, version = family["id"], release["id"]
            folder = ROOT/f"schemes/{scheme}/constructions/{version}"
            manifests = c.read(folder/"upstream-manifests.json")
            spec = [{k: m.get(k) for k in ("parameters", "parameter_bits", "distribution", "algorithms", "encoding", "kdf", "implementation")} for m in manifests]
            definition = {"format": "crucible-construction-v1", "scheme": scheme, "release": version,
                "specification_sha256": c.digest(spec), "specification_source": "upstream-manifests.json",
                "parameter_domain": {"kind": "enumerated", "meaning": "Exact tuples admitted by this frozen construction release; not an assertion of security or correctness"},
                "configurations": []}
            for m in manifests:
                params = dict(m["parameters"])
                params.pop("claimed_nist_category", None)
                # These identifiers enter the specified transcript KDF, unlike display stage numbers.
                if scheme in ("teaching-dh-kem", "rsa-kem") or version == "curve-compressed-v2": params["transcript_profile"] = m["id"]
                if scheme == "rsa-kem": params["modulus_bits"] = m["parameter_bits"]
                enc = m["encoding"]
                sizes = {name: enc.get(name+"_bytes") for name in ("public_key", "ciphertext", "shared_secret")}
                sizes["private_key"] = None
                codec = "Private-key serialization not specified by this imported manifest"
                if scheme == "teaching-dh-kem":
                    sizes["private_key"] = (int(params["exponent_upper_bound"],16).bit_length()+7)//8
                    codec = "Evaluation codec v1: x in [1,M] as ceil(bit_length(M)/8) big-endian bytes; the configuration is supplied separately"
                elif scheme == "dhkem-x25519" and version == "curve-compressed-v2":
                    sizes["private_key"] = 1 + ((params["q"]-1).bit_length()+7)//8
                    codec = "Evaluation codec ec-scalar-context-v1: one-byte frozen curve code 1..50 followed by scalar x in [1,q-1] as ceil(bit_length(q-1)/8) big-endian bytes; reject a curve-code mismatch"
                elif scheme == "rsa-kem":
                    sizes["private_key"] = rsa_private_bytes(params["modulus_bits"])
                    codec = RSA_PRIVATE_CODEC
                elif scheme == "frodokem" and version == "anchor-research-v3":
                    sizes["private_key"] = 48 + 31*params["n"]; codec = "Existing serialized fallback || pk || S (uint16le) || H(pk)"
                elif scheme == "ml-kem" and version == "compressed-research-v4":
                    sizes["private_key"] = 3*params["n"]*params["rank"] + 96; codec = "Existing serialized PKE secret || pk || H(pk) || fallback"
                elif scheme == "sntrup":
                    sizes["private_key"] = 3*((params["p"]+3)//4) + sizes["public_key"] + 32; codec = "Pinned NTRU Prime serialized decapsulation key"
                elif scheme == "hqc" and version == "modeled-research-v3":
                    sizes["private_key"] = sizes["public_key"]+80; codec = "Native HQC-1-derived serialized decapsulation key"
                elif scheme == "classic-mceliece" and version == "length-research-v1":
                    sizes["private_key"] = 6056+params["n"]//8; codec = "Native general-n 348864-derived serialized decapsulation key"
                elif scheme == "dhkem-x25519" and version == "1":
                    sizes["private_key"] = 32; codec = "RFC9180 X25519 scalar bytes"
                if "parameter_set" in params:
                    prefix = params["parameter_set"].lower().replace("-", "_")
                    if prefix.startswith("ml_kem_"): prefix = prefix.replace("ml_kem_", "ml_kem_", 1)
                    sizes["private_key"] = constants["OQS_KEM_"+prefix+"_length_secret_key"]
                    codec = "Pinned liboqs 0.16.0 complete serialized decapsulation key"
                # Fixed public parameters are part of this named implementation, not an omitted per-session transfer.
                setup = {"kind": "fixed-built-in", "delivery_bytes": 0,
                         "description": "Both parties implement this named construction and exact configuration. Fixed constants are built in. Protocol negotiation, certificates, and software distribution are outside this primitive profile."}
                definition["configurations"].append({"id": c.configuration_id(definition, params), "alias": m["id"],
                    "parameters": params, "sizes": sizes, "private_key_representation": codec,
                    "size_basis": "declared-codec-lengths; native receipt required for observed cross-check",
                    "setup": setup, "correctness": {"status": "imported-claim-not-new-verification", "claim": m.get("correctness", {"status": "not-specified"})}})
            write(folder/"definition.json", definition, args.replace_generated)
            write(folder/"stages.json", {"format": "crucible-route-v1", "id": "default", "description": "Display route imported from the existing catalogue; not part of configuration identity",
                "stages": [{"label": f"Stage {i+1}", "configuration": row["id"], "upstream_alias": row["alias"]} for i,row in enumerate(definition["configurations"])]}, args.replace_generated)
            count += len(definition["configurations"])
    print(json.dumps({"configurations":count}))


if __name__ == "__main__": main()
