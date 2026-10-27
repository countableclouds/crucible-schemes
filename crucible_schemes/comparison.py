"""Conditional resource comparisons of explicitly selected archived observations.

Dominance describes recorded statistics, not equal security, a significance test,
future worst-case cost, or side-channel resistance. No fastest-run selection.
"""
import math
import statistics

OPERATIONS = ("keygen", "encapsulate", "decapsulate")
METRICS = {
    "public_key_bytes": ("Public key", "bytes", "communication"),
    "ciphertext_bytes": ("Ciphertext", "bytes", "communication"),
    "setup_bytes": ("Public setup delivery", "bytes", "communication"),
    **{op + "_ns": (op + " median", "ns", "runtime") for op in OPERATIONS},
    **{op + "_rss_bytes": (op + " process peak", "bytes", "memory") for op in OPERATIONS},
    "initialization_ns": ("Worker initialization median", "ns", "runtime"),
    **{op + "_first_ns": (op + " first-call median", "ns", "runtime") for op in OPERATIONS},
    "private_key_bytes": ("Serialized private-key storage", "bytes", "storage"),
    "executable_bytes": ("Linked executable storage", "bytes", "storage"),
}
DEFAULT_METRICS = tuple(list(METRICS)[:9])
DISCLOSURE = "Side-channel resistance is outside this evaluation baseline."


def number(value):
    if isinstance(value, dict) and set(value) == {"type", "decimal"} and value["type"] == "integer":
        value = int(value["decimal"])
    if value is None:
        return None
    if type(value) not in (int, float) or value < 0 or (type(value) is float and not math.isfinite(value)):
        raise ValueError("Invalid nonnegative resource value")
    return value


def vector(point, record):
    sizes = point["sizes_bytes"]
    values = {"public_key_bytes": sizes["public_key"], "ciphertext_bytes": sizes["ciphertext"],
              "setup_bytes": point["setup"].get("delivery_bytes"), "private_key_bytes": sizes.get("private_key"),
              "executable_bytes": record.get("executable_footprint", {}).get("binary_file_bytes")}
    for op in OPERATIONS:
        for section, key in (("computation", op + "_ns"), ("first_call", op + "_first_ns")):
            measurement = record.get(section, {}).get(op, {})
            values[key] = measurement.get("duration_ns", {}).get("median") if measurement.get("complete") else None
        rss = record.get("memory_components", {}).get(op + ":rss", {})
        values[op + "_rss_bytes"] = rss.get("values", {}).get("max") if rss.get("complete") else None
    init = record.get("initialization_ns", [])
    workers = record.get("profile", {}).get("sampling", {}).get("workers")
    values["initialization_ns"] = statistics.median(init) if init and len(init) == workers else None
    return {key: number(value) for key, value in values.items()}


def locate(data, path):
    matches = [(point, record) for point in data["configurations"] for record in point["native_evidence"] if record["record"] == path]
    if len(matches) != 1:
        raise ValueError("Select one exact native evidence record from the resource export")
    return matches[0]


def evaluate(a, b, metrics, profile_a, profile_b):
    metrics = list(metrics)
    if not metrics or len(set(metrics)) != len(metrics) or any(key not in METRICS for key in metrics):
        raise ValueError("Select distinct supported resource metrics")
    # Object encodings do not depend on the benchmark machine. Executable storage does.
    machine = any(METRICS[key][2] in ("runtime", "memory") or key == "executable_bytes" for key in metrics)
    matching = bool(profile_a) and profile_a == profile_b
    rows = []
    for key in metrics:
        x, y = number(a.get(key)), number(b.get(key))
        relation = "missing" if x is None or y is None else "a-lower" if x < y else "b-lower" if x > y else "equal"
        rows.append({"metric": key, "label": METRICS[key][0], "unit": METRICS[key][1], "a": x, "b": y, "relation": relation})
    relations = {row["relation"] for row in rows}
    if machine and not matching:
        result = "incomparable-profiles"
    elif "missing" in relations:
        result = "incomplete"
    elif "a-lower" in relations and "b-lower" in relations:
        result = "tradeoff"
    elif "a-lower" in relations:
        result = "a-dominates"
    elif "b-lower" in relations:
        result = "b-dominates"
    else:
        result = "equal"
    return {"result": result, "metrics": rows}


def compare(data, left, right, metrics=DEFAULT_METRICS, assumption=None):
    a, ar = locate(data, left); b, br = locate(data, right)
    result = evaluate(vector(a, ar), vector(b, br), metrics, ar["comparison_profile"], br["comparison_profile"])
    if assumption is not None and (not isinstance(assumption, str) or not assumption.strip() or len(assumption) > 4000):
        raise ValueError("Comparison assumption must be a nonempty description of at most 4000 characters")
    def identity(point, record):
        return {"scheme": point["scheme"], "release": point["release"], "configuration": point["configuration"],
                "implementation": record.get("implementation"), "build_sha256": record.get("build_sha256"),
                "record": record["record"], "comparison_profile": record["comparison_profile"]}
    return {"format": "crucible-resource-comparison-v1", "a": identity(a, ar), "b": identity(b, br), **result,
            "eligibility_assumption": assumption, "eligibility_verified": False,
            "scope": "Pareto comparison of selected recorded resource statistics; security and correctness eligibility are external assumptions. No statistical significance or worst-case guarantee is inferred.",
            "side_channels": DISCLOSURE}
