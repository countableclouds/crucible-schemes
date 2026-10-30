"""Data-only validation and comparison. This module does not verify proofs."""
from fractions import Fraction
import hashlib
import math
import re

from crucible_schemes import catalogue as c

CIRCUIT_FORMAT = "crucible-known-attack-bound-v1"
FORMAT = "crucible-known-attack-bound-v2"
HASH = re.compile(r"[0-9a-f]{64}\Z")
DECIMAL = re.compile(r"0|[1-9][0-9]*\Z")
CIRCUIT_MODEL = {
    "id": "classical-circuit-cca-single-target-v1",
    "game": "single-user-single-challenge-IND-CCA2",
    "challenge_bit": "uniform; success is Pr[guess equals bit]",
    "challenge_distribution": "b=1 supplies the honest encapsulated key; b=0 supplies an independent uniform key; both supply the same honest ciphertext",
    "target_sampling": "specified honest Setup, KeyGen and Encaps; conditioned only on their declared success",
    "public_information": "declared public setup, exact configuration and recipient public key; no honest secret key or encapsulation randomness",
    "random_key": "independent uniform bit string of the configuration's fixed shared-secret length",
    "oracle": "classical adaptive Decaps queries, before and after the challenge; post-challenge queries equal to the challenge ciphertext are forbidden",
    "oracle_response": "the pinned mathematical Decaps output, including its specified rejection behavior; no implementation side channels",
    "oracle_query_limit": str(1 << 64),
    "oracle_cost": "oracle internals excluded; adversary request/response processing counted",
    "win_probability_target": {"numerator": "3", "denominator": "4"},
    "machine": "unrolled classical Boolean circuits with AND, XOR and NOT each costing one gate",
    "wires": "constants, fixed routing and fanout free; addressed lookup requires an explicit circuit",
    "work": "total gate count at the declared finite cutoff, including attack preprocessing for one target",
    "randomness": "independent random input bits; sampling transformations counted",
    "memory": "live circuit bits; record an upper bound, distinct from measured process RAM",
    "memory_limit_bits": None,
    "depth_limit": None,
    "preprocessing_reuse_targets": "1",
    "quantum": False,
    "side_channels": "outside this mathematical protocol experiment",
}
CIRCUIT_MODEL_SHA256 = c.digest(CIRCUIT_MODEL)
MODEL = {
    **CIRCUIT_MODEL,
    "id": "classical-ram-gates-cca-single-target-v1",
    "machine": "classical bit computation with ideal random-access bit memory; AND, XOR, NOT and a one-bit conditional branch each cost one RAM-gate equivalent",
    "wires": "fixed local routing and fanout are free; persistent addressed memory uses charged read/write ports",
    "ram_read": "one RAM-gate equivalent per bit read, independent of address, memory capacity and distance",
    "ram_write": "one RAM-gate equivalent per bit written, independent of address, memory capacity and distance",
    "addressing": "address computation, comparisons and data-dependent selection are charged Boolean computation; ideal memory-port decoding is included in the access price",
    "word_operations": "a w-bit memory transfer costs w; integer arithmetic, hashes and group operations require explicit bit-operation recipes",
    "control": "input-independent schedules may be unrolled for free; a data-dependent branch costs one operation after computing its condition; counters and computed addresses are charged",
    "initial_memory": "blank memory contains zeros; loading or computing attack-specific tables is charged; official public setup constants and input wires remain available as specified",
    "work": "elementary bit operations plus bits read plus bits written by the finite cutoff, including attack preprocessing for one target",
    "memory": "peak live bits in addressed memory and local computation state; a positive finite bound is required when memory ports are used",
    "depth": "logical dependency-depth upper bound with unit-latency operations; not physical wall-clock time",
}
MODEL_SHA256 = c.digest(MODEL)
MODELS = {MODEL_SHA256: MODEL, CIRCUIT_MODEL_SHA256: CIRCUIT_MODEL}
MAX_BITS = 4096


def profile(name="ram"):
    if name == "ram": return MODEL
    if name == "circuit": return CIRCUIT_MODEL
    raise ValueError("Unknown computation profile")


def metric(sha):
    if sha == MODEL_SHA256:
        return {"label":"Classical RAM gate model", "unit": "RAM-gate equivalents", "axis_label": "log₂ RAM gates",
                "description": "Elementary bit operations + bits read + bits written; ideal constant-price memory access."}
    if sha == CIRCUIT_MODEL_SHA256:
        return {"label":"Historical Boolean circuit model", "unit": "Boolean circuit gates", "axis_label": "log₂ circuit gates",
                "description": "Literal Boolean circuits; addressed lookups require explicit circuitry."}
    raise ValueError("Unknown computation profile")


def natural(value):
    if not isinstance(value, str) or len(value) > 1234 or not DECIMAL.fullmatch(value):
        raise ValueError("Use canonical nonnegative decimal strings for exact counts")
    result = int(value)
    if result.bit_length() > MAX_BITS:
        raise ValueError("Exact arithmetic precision limit")
    return result


def probability(value):
    if not isinstance(value, dict) or set(value) != {"numerator", "denominator"}:
        raise ValueError("Probability requires exact numerator and denominator")
    n, d = natural(value["numerator"]), natural(value["denominator"])
    if not 0 <= n <= d or d == 0:
        raise ValueError("Probability must be between zero and one")
    return Fraction(n, d)


def rational(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def recovery_to_win(success, key_bits):
    """Equality distinguisher; recovery algorithm cannot see the test key.

    A real key matches with probability >= success. A random key matches a
    fixed-length output with probability 2^-key_bits, at most that on abort.
    """
    if not isinstance(success, Fraction) or not 0 <= success <= 1:
        raise ValueError("Recovery success must be an exact probability")
    if type(key_bits) is not int or not 1 <= key_bits <= 4000:
        raise ValueError("Unsupported key length")
    return Fraction(1, 2) + (success - Fraction(1, 1 << key_bits)) / 2


def expression(tree, constants, depth=0, budget=None):
    """Bounded arithmetic, never eval or code import. No floating-point costs."""
    budget = [2048] if budget is None else budget
    budget[0] -= 1
    if depth > 24 or budget[0] < 0:
        raise ValueError("Cost expression complexity limit")
    if isinstance(tree, str):
        return natural(tree)
    if not isinstance(tree, dict) or len(tree) != 1:
        raise ValueError("Invalid cost expression")
    if set(tree) == {"ref"}:
        if not isinstance(tree["ref"], str) or tree["ref"] not in constants:
            raise ValueError("Unknown cost constant")
        return natural(constants[tree["ref"]])
    op, args = next(iter(tree.items()))
    if not isinstance(args, list) or not 1 <= len(args) <= 32:
        raise ValueError("Invalid expression operands")
    xs = [expression(x, constants, depth+1, budget) for x in args]
    if op == "add":
        result = sum(xs)
    elif op == "mul":
        result = 1
        for x in xs:
            result *= x
            if result.bit_length() > MAX_BITS:
                raise ValueError("Cost expression precision limit")
    elif op == "pow2" and len(xs) == 1 and xs[0] < MAX_BITS:
        result = 1 << xs[0]
    elif op == "sub" and len(xs) == 2 and xs[0] >= xs[1]:
        result = xs[0] - xs[1]
    elif op == "ceil_div" and len(xs) == 2 and xs[1] > 0:
        result = (xs[0] + xs[1] - 1) // xs[1]
    else:
        raise ValueError("Unsupported or out-of-range cost operator")
    if result.bit_length() > MAX_BITS:
        raise ValueError("Cost expression precision limit")
    return result


def protocol_identity(definition, config, root=c.ROOT):
    """Keep existing configuration IDs; add the implementation-free protocol pin."""
    folder = root / "schemes" / definition["scheme"] / "constructions" / definition["release"]
    if definition.get("specification_method", "canonical-imported-fields-v1") == "file-sha256":
        return c.digest({"method": "authored-specification-and-parameters-v1",
                         "specification": definition["specification_sha256"], "parameters": config["parameters"]})
    manifests = c.read(c.local_file(folder, definition["specification_source"]))
    matches = [m for m in manifests if m["id"] == config.get("alias")]
    if len(matches) != 1:
        raise ValueError("Configuration needs an unambiguous protocol manifest")
    return c.digest({k: matches[0].get(k) for k in
                     ("parameters", "parameter_bits", "distribution", "algorithms", "encoding", "kdf")})


def file_pin(path, root=c.ROOT):
    p = c.local_file(root, path)
    return {"path": path, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def check_pin(pin, root=c.ROOT):
    if not isinstance(pin, dict) or set(pin) != {"path", "sha256"}:
        raise ValueError("Invalid artifact pin")
    if not isinstance(pin["sha256"], str) or not HASH.fullmatch(pin["sha256"]):
        raise ValueError("Invalid SHA-256")
    if file_pin(pin["path"], root) != pin:
        raise ValueError("Evidence differs from pinned content")


def validate(record, root=c.ROOT):
    required = {"format", "id", "label", "target", "comparison_model_sha256", "evidence_kind",
                "statement", "success", "cost", "proof", "artifacts", "dependencies"}
    if not isinstance(record, dict):
        raise ValueError("Invalid attack-bound fields")
    ram = record.get("format") == FORMAT
    if ram: required.add("derivation")
    if set(record) != required or record["format"] not in {FORMAT, CIRCUIT_FORMAT}:
        raise ValueError("Invalid attack-bound fields")
    c.slug(record["id"])
    if not isinstance(record["label"], str) or not 1 <= len(record["label"].strip()) <= 200:
        raise ValueError("A readable attack label is required")
    expected_model = MODEL_SHA256 if ram else CIRCUIT_MODEL_SHA256
    if record["comparison_model_sha256"] != expected_model:
        raise ValueError("Unknown comparison model; explicit conversion required")
    if record["evidence_kind"] != "proof-supplied":
        raise ValueError("This version admits proof records only")
    if not isinstance(record["statement"], str) or not 1 <= len(record["statement"]) <= 4000:
        raise ValueError("A scoped theorem statement is required")
    t = record["target"]
    if not isinstance(t, dict) or set(t) != {"scheme", "release", "configuration", "parameters", "specification_sha256", "protocol_sha256"}:
        raise ValueError("Exact target binding required")
    d = c.construction(t["scheme"], t["release"], root)
    config = c.select(d, parameters=t["parameters"])
    if config["id"] != t["configuration"] or t["specification_sha256"] != d["specification_sha256"] or t["protocol_sha256"] != protocol_identity(d, config, root):
        raise ValueError("Attack bound targets another configuration or protocol")
    key_bytes = config["sizes"]["shared_secret"]
    if type(key_bytes) is not int or key_bytes < 1:
        raise ValueError("This profile requires a declared fixed positive shared-secret length")
    success = record["success"]
    if not isinstance(success, dict) or set(success) != {"kind", "probability_lower_bound"}:
        raise ValueError("Success semantics are required")
    if success["kind"] != "IND-CCA-game-win-probability":
        raise ValueError("Recovery and distinguishing probabilities cannot be mixed")
    p = probability(success["probability_lower_bound"])
    cost = record["cost"]
    cost_fields = {"kind", "constants", "preprocessing_gates", "online_gates", "live_bits_upper_bound", "depth_upper_bound", "decapsulation_queries"}
    access_fields = {phase+"_"+action+"_bits" for phase in ("preprocessing","online") for action in ("read","write")}
    if ram: cost_fields.update(access_fields)
    if not isinstance(cost, dict) or set(cost) != cost_fields:
        raise ValueError("Complete cost accounting required")
    if cost["kind"] != "finite-cutoff-upper-bound":
        raise ValueError("Expected cost needs a proved finite-cutoff conversion")
    constants = cost["constants"]
    if not isinstance(constants, dict) or len(constants) > 64:
        raise ValueError("Invalid cost constants")
    for name, value in constants.items():
        c.slug(name); natural(value)
    prep = expression(cost["preprocessing_gates"], constants)
    online = expression(cost["online_gates"], constants)
    accesses = {name:expression(cost[name],constants) if ram else 0 for name in access_fields}
    total = prep + online + sum(accesses.values())
    if not 0 < total or total.bit_length() > MAX_BITS:
        raise ValueError("Positive bounded total gate count required")
    queries = natural(cost["decapsulation_queries"])
    if queries > int(MODELS[expected_model]["oracle_query_limit"]):
        raise ValueError("Oracle query budget exceeded")
    for name in ("live_bits_upper_bound", "depth_upper_bound"):
        if cost[name] is not None:
            expression(cost[name], constants)
    if sum(accesses.values()) and (cost["live_bits_upper_bound"] is None or expression(cost["live_bits_upper_bound"],constants) == 0):
        raise ValueError("Addressed RAM use requires a positive finite live-memory bound")
    check_pin(record["proof"], root)
    if not isinstance(record["artifacts"], list) or not 1 <= len(record["artifacts"]) <= 64:
        raise ValueError("Pinned attack and calculation artifacts required")
    for pin in record["artifacts"]:
        check_pin(pin, root)
    deps = record["dependencies"]
    if not isinstance(deps, list) or len(deps) > 64:
        raise ValueError("Invalid proof dependencies")
    seen = set()
    for dep in deps:
        if not isinstance(dep, dict) or set(dep) != {"id", "status", "statement"}:
            raise ValueError("Invalid dependency record")
        c.slug(dep["id"])
        if dep["id"] in seen or dep["status"] not in {"specified", "proved-in-supplied-argument", "unproved"}:
            raise ValueError("Invalid or repeated dependency")
        if not isinstance(dep["statement"], str) or not 1 <= len(dep["statement"]) <= 4000:
            raise ValueError("Dependency statement required")
        seen.add(dep["id"])
    if ram and record["derivation"] is not None:
        validate_embedding(record, root)
    return {"record_sha256": c.digest(record), "comparison_model_sha256":expected_model,
            "total_gates_upper_bound": str(total), "log2_gates_upper_bound": math.log2(total),
            "preprocessing_gates_upper_bound":str(prep+accesses["preprocessing_read_bits"]+accesses["preprocessing_write_bits"]),
            "online_gates_upper_bound":str(online+accesses["online_read_bits"]+accesses["online_write_bits"]),
            "elementary_bit_operations_upper_bound":str(prep+online),
            "memory_read_bits_upper_bound":str(accesses["preprocessing_read_bits"]+accesses["online_read_bits"]),
            "memory_write_bits_upper_bound":str(accesses["preprocessing_write_bits"]+accesses["online_write_bits"]),
            "live_bits_upper_bound":None if cost["live_bits_upper_bound"] is None else str(expression(cost["live_bits_upper_bound"],constants)),
            "meets_success_target": p >= probability(MODELS[expected_model]["win_probability_target"]),
            "unproved_dependencies": [x["id"] for x in deps if x["status"] == "unproved"],
            "validation": "identity, arithmetic and artifact checks; not mathematical proof verification"}


def validate_embedding(record, root=c.ROOT):
    """Check the explicit circuit-to-RAM conversion, never a silent model relabel."""
    derivation=record["derivation"]
    if not isinstance(derivation,dict) or set(derivation) != {"rule","source_record_sha256","source_record"} or derivation["rule"] != "circuit-embedding-v1":
        raise ValueError("Unknown model-conversion derivation")
    source=derivation["source_record"]
    if not isinstance(source,dict) or source.get("format") != CIRCUIT_FORMAT:
        raise ValueError("Embedding requires an original circuit record; nested conversions are not allowed")
    validate(source,root)
    if derivation["source_record_sha256"] != c.digest(source) or record["target"] != source["target"]:
        raise ValueError("Conversion source or target mismatch")
    if probability(record["success"]["probability_lower_bound"]) > probability(source["success"]["probability_lower_bound"]):
        raise ValueError("A machine conversion cannot improve attack success")
    old,new=source["cost"],record["cost"]
    for field in ("preprocessing_gates","online_gates","live_bits_upper_bound","depth_upper_bound"):
        before,after=old[field],new[field]
        if before is None:
            if after is not None: raise ValueError("Embedding cannot invent an unproved bound")
        elif after is None or expression(after,new["constants"]) < expression(before,old["constants"]):
            raise ValueError("Embedding cannot silently reduce a source bound")
    if new["decapsulation_queries"] != old["decapsulation_queries"]:
        raise ValueError("Embedding must preserve oracle usage")
    if record["dependencies"][:len(source["dependencies"])] != source["dependencies"]:
        raise ValueError("Embedding must retain every source premise")
    expected=file_pin("security/proofs/circuit-to-ram-v1.txt",root)
    if record["proof"] != expected:
        raise ValueError("Embedding requires the pinned conversion argument")
    for pin in [source["proof"],*source["artifacts"]]:
        if pin not in record["artifacts"]:
            raise ValueError("Embedding must retain its proof artifact closure")


def review_status(record, reviews):
    """Reviews are a separately maintained, trusted registry, never author flags."""
    if not isinstance(reviews, dict) or set(reviews) != {"format", "reviews"} or reviews["format"] != "crucible-attack-reviews-v1" or not isinstance(reviews["reviews"], list):
        raise ValueError("Invalid review registry")
    matches = []
    seen = set()
    for entry in reviews["reviews"]:
        if not isinstance(entry, dict) or set(entry) != {"record_sha256", "decision", "reviewer", "review_reference"}:
            raise ValueError("Invalid review entry")
        sha = entry["record_sha256"]
        if not isinstance(sha, str) or not HASH.fullmatch(sha) or sha in seen:
            raise ValueError("Duplicate or malformed review identity")
        if entry["decision"] not in {"accepted", "rejected", "withdrawn"} or any(not isinstance(entry[x],str) or not entry[x].strip() for x in ("reviewer", "review_reference")):
            raise ValueError("Review needs a decision, reviewer and reference")
        seen.add(sha)
        if sha == c.digest(record):
            matches.append(entry)
    status=matches[0]["decision"] if matches else "pending"
    if status in {"pending","accepted"} and record.get("format") == FORMAT and record.get("derivation"):
        source_status=review_status(record["derivation"]["source_record"],reviews)
        if source_status in {"rejected","withdrawn"}:
            return "source-"+source_status
    return status


def compare(left, right, reviews, root=c.ROOT):
    a, b = validate(left, root), validate(right, root)
    statuses = [review_status(x, reviews) for x in (left, right)]
    same_model = left["comparison_model_sha256"] == right["comparison_model_sha256"]
    eligible = (same_model and all(x["meets_success_target"] and not x["unproved_dependencies"] for x in (a, b))
                and all(status in {"pending", "accepted"} for status in statuses))
    return {"format": "crucible-attack-comparison-v1", "comparison_model": MODELS[left["comparison_model_sha256"]] if same_model else None,
            "same_comparison_model":same_model,
            "comparable_attack_bounds": eligible, "reviews": statuses,
            "reviewed_comparison": eligible and statuses == ["accepted", "accepted"],
            "left": a, "right": b,
            "smaller_documented_budget": ("tie" if a["total_gates_upper_bound"] == b["total_gates_upper_bound"] else
                "left" if int(a["total_gates_upper_bound"]) < int(b["total_gates_upper_bound"]) else "right") if eligible else None,
            "meaning": "Comparison of supplied attack upper bounds in the same experiment; an ordering of actual scheme security does not follow."}
