"""Instantiate exact DH/RSA bounds and dispatch other exact target bindings.

The accepted source identities are deliberate: a new construction cannot inherit
an old proof merely by having similarly named parameters.
"""
from fractions import Fraction

from crucible_schemes import catalogue as c
from . import circuits as gates, model

PINNED = {
    ("teaching-dh-kem", "7"): "075c9049de9b160c52e4903aa21c7a3dc4c6b4b75bcf10b6407ca6fccce38ff3",
    ("rsa-kem", "4"): "a507190de32f906b55ca8a83f0f7732c0302795b4e06ec3c738743d4edf07e6e",
}
PROOF_DEPENDENCIES = {
    "dh-bsgs-v1": ("security/proofs/dh-enumeration-v1.txt",),
    "rsa-trial-division-v1": ("security/proofs/rsa-enumeration-v1.txt",),
}


def ref(name):
    return {"ref": name}


def record(definition, config, attack, constants, prep, online, root=c.ROOT):
    target = {"scheme": definition["scheme"], "release": definition["release"],
              "configuration": config["id"], "parameters": config["parameters"], "specification_sha256": definition["specification_sha256"],
              "protocol_sha256": model.protocol_identity(definition, config, root)}
    key_bits = 8 * config["sizes"]["shared_secret"]
    success = model.recovery_to_win(Fraction(1), key_bits)
    result = {
        "format": model.CIRCUIT_FORMAT, "id": attack + "-" + config["id"][:20],
        "label": {"dh-enumeration-v1":"Exhaustive DH interval search (baseline)",
                  "dh-bsgs-v1":"Deterministic DH baby-step/giant-step with charged sorting",
                  "rsa-enumeration-v1":"Exhaustive RSA preimage search (loose baseline)",
                  "rsa-trial-division-v1":"Deterministic trial division and RSA inversion (baseline)"}[attack],
        "target": target, "comparison_model_sha256": model.CIRCUIT_MODEL_SHA256,
        "evidence_kind": "proof-supplied",
        "statement": "The supplied fixed-schedule public-input attack recovers the complete honest KEM secret and yields the stated IND-CCA win probability within the calculated gate budget.",
        "success": {"kind": "IND-CCA-game-win-probability", "probability_lower_bound": model.rational(success)},
        "cost": {"kind": "finite-cutoff-upper-bound", "constants": {k: str(v) for k,v in constants.items()},
                 "preprocessing_gates": prep, "online_gates": online,
                 "live_bits_upper_bound": {"add": [prep, online, str(8*constants["transcript_bytes"] + 5*constants["width"] + 1024)]},
                 "depth_upper_bound": {"add": [prep, online]}, "decapsulation_queries": "0"},
        "proof": model.file_pin("security/proofs/"+attack+".txt", root),
        "artifacts": [model.file_pin(p, root) for p in ("security/proofs/circuit-recipes-v1.txt",
                     "crucible_security/circuits.py", "crucible_security/bounds.py",
                     *PROOF_DEPENDENCIES.get(attack, ()))],
        "dependencies": [
            {"id": "honest-experiment", "status": "specified", "statement": "The exact pinned construction's declared successful honest Setup/KeyGen/Encaps distribution and concrete transcript hash."},
            {"id": "attack-algebra", "status": "proved-in-supplied-argument", "statement": "The attack recovers the mathematical shared value on every valid honest transcript, by the accompanying algebraic argument."},
            {"id": "gate-recipes", "status": "proved-in-supplied-argument", "statement": "The explicit arithmetic and SHA-256 circuits have the finite counts derived in circuit-recipes-v1.txt."},
        ],
    }
    model.validate(result, root)
    return result


def instantiate(definition, config, root=c.ROOT):
    identity = definition["scheme"], definition["release"]
    if identity not in PINNED:
        from .family_bounds import instantiate as instantiate_family
        return instantiate_family(definition, config, root)
    if definition["specification_sha256"] != PINNED[identity]:
        raise ValueError("The supplied theorem has not been bound to this changed specification")
    if config["sizes"]["shared_secret"] != 32:
        raise ValueError("Proof binding expects the pinned 256-bit KEM output")
    folder = root/"schemes"/definition["scheme"]/"constructions"/definition["release"]
    manifest = next(m for m in c.read(folder/definition["specification_source"]) if m["id"] == config["alias"])
    width = 8 * config["sizes"]["ciphertext"]
    multiply = gates.mul_mod_gates(width)
    domain = bytes.fromhex(manifest["kdf"]["domain_hex"])
    profile_bytes = len(manifest["profile_id"].encode("ascii"))
    params = config["parameters"]
    if identity[0] == "teaching-dh-kem":
        length = len(domain)+28+profile_bytes+6*(width//8)
        count = int(params["exponent_upper_bound"], 16)
        p,q,g = (int(params[name],16) for name in ("p","q","g"))
        if not 1 <= count < q or pow(g,q,p) != 1:
            raise ValueError("BSGS needs the declared exponent interval and g^q=1")
        constants = {"width": width, "candidates": count, "transcript_bytes": length,
                     "iteration_gates": 2*multiply+6*width-1,
                     "hash_and_key_equality": gates.sha256_gates(length)+gates.equality_gates(256)}
        linear = record(definition, config, "dh-enumeration-v1", constants, "0",
                        {"add": [{"mul": [ref("candidates"),ref("iteration_gates")]},ref("hash_and_key_equality")]}, root)
        m,j,n,b = gates.bsgs_shape(count)
        level = n.bit_length()-1
        exponent = q-m%q
        d,v = 2*b+1,width+2+b
        constants = {"width": width, "transcript_bytes": length, "baby_steps": m,
                     "giant_steps": j, "sorting_rows": n, "index_bits": b,
                     "preprocessing": (exponent.bit_length()+exponent.bit_count()+m-1)*multiply,
                     "giant_step_gates": (j-1)*multiply,
                     "sort_gates": (n*level*(level+1)//4)*(6*(width+1)+1+6*v),
                     "scan_gates": (n-1)*(3*(width+1)-1+2+12*b),
                     "assemble_exponent_gates": 5*d*(b+1),
                     "shared_element_gates": d*(2*multiply+3*width),
                     "hash_and_key_equality": gates.sha256_gates(length)+gates.equality_gates(256)}
        bsgs = record(definition,config,"dh-bsgs-v1",constants,ref("preprocessing"),
                      {"add": [ref(k) for k in ("giant_step_gates","sort_gates","scan_gates",
                                "assemble_exponent_gates","shared_element_gates","hash_and_key_equality")]},root)
        return [linear,bsgs]
    if int(params["e"],16) != 65537:
        raise ValueError("RSA proof binding expects exponent 65537")
    length = len(domain)+20+profile_bytes+3*(width//8)+3
    constants = {"width": width, "modulus_bits": params["modulus_bits"], "transcript_bytes": length,
                 "iteration_gates": 19*multiply+15*width+1,
                 "hash_and_key_equality": gates.sha256_gates(length)+gates.equality_gates(256)}
    linear=record(definition,config,"rsa-enumeration-v1",constants,"0",
                   {"add": [{"mul": [{"pow2": [ref("modulus_bits")]},ref("iteration_gates")]},ref("hash_and_key_equality")]},root)
    n=params["modulus_bits"];wide=width+17
    constants={"width":width,"modulus_bits":n,"transcript_bytes":length,
               "trial_count":(1<<((n+1)//2))-2,
               "trial_gates":gates.division_gates(width,width)+6*width-1,
               "other_factor_gates":gates.division_gates(width,width),
               "totient_gates":2*(6*width+1)+6*width*width,
               "private_exponent_gates":gates.division_gates(width,17)+32*gates.mul_mod_gates(17)+103+6*wide*wide+5*wide+gates.division_gates(wide,17),
               "decryption_gates":width*(2*multiply+3*width),
               "hash_and_key_equality":gates.sha256_gates(length)+gates.equality_gates(256)}
    trial=record(definition,config,"rsa-trial-division-v1",constants,"0",
                 {"add":[{"mul":[ref("trial_count"),ref("trial_gates")]},*[ref(k) for k in
                           ("other_factor_gates","totient_gates","private_exponent_gates","decryption_gates","hash_and_key_equality")]]},root)
    return [linear,trial]


def for_model(definition, config, root=c.ROOT, model_name="ram"):
    model.profile(model_name)
    records=instantiate(definition,config,root)
    if model_name == "circuit": return records
    from .ram import from_circuit
    return [from_circuit(record,root) for record in records]
