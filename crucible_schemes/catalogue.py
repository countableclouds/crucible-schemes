"""Read-only parameter selection. No imports or execution of scheme code.

The construction defines admissibility; a route merely selects configurations.
Mathematical correctness and the existence of a runnable implementation are
separate evidence, not consequences of passing these structural checks.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SLUG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}\Z")
SPEC_FIELDS=("parameters", "parameter_bits", "distribution", "algorithms", "encoding", "kdf", "implementation")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read(path, limit=16_000_000):
    path = Path(path)
    if path.stat().st_size > limit:
        raise ValueError("Document exceeds inspection limit")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(path.read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def slug(value):
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise ValueError("Invalid identifier")
    return value


def local_file(root, name):
    if not isinstance(name, str) or "\\" in name:
        raise ValueError("Invalid package path")
    p = Path(name)
    if p.is_absolute() or str(p) != name or any(x in (".", "..") for x in p.parts):
        raise ValueError("Noncanonical package path")
    target = root / p
    if (not target.is_file() or not target.resolve().is_relative_to(root.resolve())
            or any((root.joinpath(*p.parts[:i])).is_symlink() for i in range(1, len(p.parts)+1))):
        raise ValueError("Missing or escaping package file")
    return target


def family(scheme, root=ROOT):
    return read(local_file(root, f"schemes/{slug(scheme)}/package.json"))


def construction(scheme, release=None, root=ROOT):
    f = family(scheme, root)
    release = release or f["current_research"]
    if release not in [x["id"] for x in f["constructions"]]:
        raise ValueError("Unknown construction release")
    path = local_file(root, f"schemes/{slug(scheme)}/constructions/{slug(release)}/definition.json")
    value = read(path)
    if value.get("format") != "crucible-construction-v1" or value["scheme"] != scheme or value["release"] != release:
        raise ValueError("Construction identity mismatch")
    spec=local_file(path.parent,value["specification_source"])
    method=value.get("specification_method","canonical-imported-fields-v1")
    if method=="canonical-imported-fields-v1": actual=digest([{k:m.get(k) for k in SPEC_FIELDS} for m in read(spec)])
    elif method=="file-sha256": actual=hashlib.sha256(spec.read_bytes()).hexdigest()
    else: raise ValueError("Unknown specification identity method")
    if actual!=value["specification_sha256"]:raise ValueError("Specification differs from its pinned identity")
    return value


def configuration_id(definition, parameters):
    return digest({"format": "crucible-configuration-v1", "scheme": definition["scheme"],
                   "release": definition["release"], "specification": definition["specification_sha256"],
                   "parameters": parameters})


def expression(value, parameters, depth=0):
    """Small integer DSL for extensible domains and byte formulae; no eval()."""
    if depth > 24:
        raise ValueError("Expression depth limit")
    if type(value) is int:
        result = value
    elif isinstance(value, dict) and set(value) == {"param"}:
        result = parameters[value["param"]]
    elif isinstance(value, dict) and len(value) == 1:
        op, args = next(iter(value.items()))
        if not isinstance(args, list) or not 1 <= len(args) <= 16:
            raise ValueError("Invalid expression operands")
        xs = [expression(x, parameters, depth+1) for x in args]
        if op == "add": result = sum(xs)
        elif op == "mul":
            result = 1
            for x in xs:
                result *= x
                if result.bit_length() > 4096: raise ValueError("Expression precision limit")
        elif op == "sub" and len(xs) == 2: result = xs[0]-xs[1]
        elif op == "mod" and len(xs) == 2 and xs[1] > 0: result = xs[0] % xs[1]
        elif op == "ceil_div" and len(xs) == 2 and xs[0] >= 0 and xs[1] > 0: result = (xs[0]+xs[1]-1)//xs[1]
        elif op == "bit_length" and len(xs) == 1 and xs[0] >= 0: result = xs[0].bit_length()
        else: raise ValueError("Unsupported expression")
    else:
        raise ValueError("Expression must use bounded integer operators")
    if type(result) is not int or result.bit_length() > 4096:
        raise ValueError("Invalid expression result")
    return result


def admitted(definition, parameters):
    domain = definition["parameter_domain"]
    if not isinstance(parameters, dict):
        raise ValueError("Parameters must be an object")
    if domain["kind"] == "enumerated":
        # Canonical bytes distinguish true from 1 and retain arbitrarily large integers.
        return any(canonical(parameters) == canonical(x["parameters"]) for x in definition["configurations"])
    if domain["kind"] != "constrained":
        raise ValueError("Unsupported parameter domain")
    fields = domain["fields"]
    if set(parameters) != set(fields): return False
    for key, rule in fields.items():
        v = parameters[key]
        expected = {"integer": int, "string": str, "boolean": bool}.get(rule["type"])
        if expected is None or type(v) is not expected: return False
        if type(v) is int and (v.bit_length() > 4096 or v < rule.get("minimum", v) or v > rule.get("maximum", v)): return False
        if type(v) is str and (not v or len(v) > 4096): return False
        if "values" in rule and canonical(v) not in [canonical(x) for x in rule["values"]]: return False
    for rule in domain.get("constraints", []):
        a, b = [expression(x, parameters) for x in rule["arguments"]]
        op = rule["operator"]
        if op not in ("eq", "le", "lt", "ge", "gt"): raise ValueError("Unknown domain relation")
        if not {"eq": a == b, "le": a <= b, "lt": a < b, "ge": a >= b, "gt": a > b}[op]: return False
    return True


def select(definition, *, parameters=None, configuration=None):
    if (parameters is None) == (configuration is None):
        raise ValueError("Select exactly one parameter tuple or configuration")
    if configuration is not None:
        matches = [x for x in definition["configurations"] if configuration in (x["id"], x.get("alias"))]
        if len(matches) != 1: raise ValueError("Unknown or ambiguous configuration")
        parameters = matches[0]["parameters"]
    if not admitted(definition, parameters):
        raise ValueError("Parameter tuple outside this construction's declared domain")
    ident = configuration_id(definition, parameters)
    row = next((x for x in definition["configurations"] if x["id"] == ident), None)
    if row is None:
        sizes = {k: expression(v, parameters) if v is not None else None for k, v in definition["size_formulas"].items()}
        if any(v is not None and v < 0 for v in sizes.values()): raise ValueError("Negative encoded size")
        row = {"id": ident, "parameters": parameters, "sizes": sizes,
               "correctness": definition.get("domain_correctness", {"status": "not-assessed"}),
               "size_basis": "declared-codec-formula", "setup": definition["setup"],
               "private_key_representation": definition.get("private_key_representation", "unspecified")}
    if row["id"] != configuration_id(definition, row["parameters"]):
        raise ValueError("Configuration identity mismatch")
    return row


def costs(definition, config, exchanges=5):
    if type(exchanges) is not int or not 1 <= exchanges <= 1_000_000:
        raise ValueError("Reuse count must be 1..1000000")
    sizes = config["sizes"]
    pk, ct = sizes.get("public_key"), sizes.get("ciphertext")
    setup = config["setup"]
    setup_bytes = setup.get("delivery_bytes")
    complete = all(type(x) is int and x >= 0 for x in (pk, ct, setup_bytes))
    total = setup_bytes + pk + exchanges*ct if complete else None
    return {"format": "crucible-resource-summary-v1", "scheme": definition["scheme"],
            "release": definition["release"], "configuration": config["id"], "parameters": config["parameters"],
            "sizes_bytes": sizes, "size_basis": config["size_basis"], "setup": setup,
            "communication": {"fresh_exchange_bytes": setup_bytes+pk+ct if complete else None,
                "cached_exchange_bytes": ct, "cached_precondition": "Recipient public key and every required public setup object already available",
                "reuse": {"exchanges": exchanges, "same_recipient_key": True, "total_bytes": total,
                         "per_exchange": {"numerator": total, "denominator": exchanges} if total is not None else None}},
            "correctness": config["correctness"], "security": {"status": "not-assessed-by-resource-pipeline"},
            "runtime": {"status": "requires-matching-native-receipt"},
            "working_ram": {"status": "requires-matching-memory-profile"}}


def validate_all(root=ROOT):
    summary = []
    for entry in read(root/"catalogue.json")["packages"]:
        f = family(entry["id"], root)
        for release in f["constructions"]:
            d = construction(f["id"], release["id"], root)
            from .implementations import registry
            registry(d, root)
            seen = set()
            for config in d["configurations"]:
                row = select(d, parameters=config["parameters"])
                if row["id"] in seen: raise ValueError("Repeated configuration")
                seen.add(row["id"])
                if set(row["sizes"])!={"public_key","private_key","ciphertext","shared_secret"}:raise ValueError("Declare all encoded object sizes, including unknown values")
                for value in row["sizes"].values():
                    if value is not None and (type(value) is not int or value < 0): raise ValueError("Invalid byte size")
            route = read(root/f"schemes/{f['id']}/constructions/{release['id']}/stages.json")
            if any(x["configuration"] not in seen for x in route["stages"]): raise ValueError("Stage references an unknown configuration")
            summary.append({"scheme": f["id"], "release": release["id"], "configurations": len(seen), "stages": len(route["stages"])})
    return summary
