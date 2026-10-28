"""Shared observation semantics for the catalogue and author-package reports."""
import math
import re

FORMAT = "crucible-evaluation-observation-draft-1"
METRICS = {
    "public_key_bytes": ("bytes", "exact-size"),
    "ciphertext_bytes": ("bytes", "exact-size"),
    "fresh_exchange_bytes": ("bytes", "exact-size"),
    "private_key_bytes": ("bytes", "exact-size"),
    "private_seed_bytes": ("bytes", "exact-size"),
    "keygen": ("seconds", "sample-median"),
    "encapsulate": ("seconds", "sample-median"),
    "decapsulate": ("seconds", "sample-median"),
    "peak_ram_keygen": ("bytes", "empirical-peak"),
    "peak_ram_encapsulate": ("bytes", "empirical-peak"),
    "peak_ram_decapsulate": ("bytes", "empirical-peak"),
    "classical": ("model-specific", "attack-work-exponent"),
    "quantum": ("model-specific", "attack-work-exponent"),
    "correctness": ("negative-log2-probability", "failure-upper-bound-exponent"),
}
OPERATIONS = ("keygen", "encapsulate", "decapsulate", "seed_expand", "decapsulate_from_seed")
for _operation in OPERATIONS:
    METRICS[_operation] = ("seconds", "sample-median")
    for _prefix in ("peak_ram", "stack_watermark", "library_heap", "process_rss"):
        METRICS[_prefix+"_"+_operation] = ("bytes", "empirical-peak")
STATUSES = {"available", "unestimated", "not-measured", "not-defined", "qualitative", "perfect-claim"}
VERIFICATIONS = {"formula-recomputed", "raw-samples-recomputed", "source-transcribed", "not-run"}
METRICS["shared_secret_bytes"] = ("bytes", "exact-size")


def validate(record):
    """Enforce plotting semantics, not the truth of cryptographic premises."""
    if record["format"] != FORMAT or record["metric"] not in METRICS:
        raise ValueError("Unknown observation format or metric")
    status, value = record["status"], record["value"]
    if status not in STATUSES:
        raise ValueError("Unknown result status")
    if status == "available":
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError("Available observations require a finite nonnegative number")
    elif value is not None:
        raise ValueError("Unavailable, qualitative and perfect claims have no plotted number")
    if status == "perfect-claim" and record["metric"] != "correctness":
        raise ValueError("Perfect agreement is a correctness claim")
    expected_unit, semantics = METRICS[record["metric"]]
    variable=semantics=="exact-size" and record["semantics"]=="sample-median-bytes"
    if (record["semantics"] != semantics and not variable) or not record["unit"]:
        raise ValueError("Quantity interpretation is missing or inconsistent")
    if expected_unit != "model-specific" and record["unit"] != expected_unit:
        raise ValueError("Metric unit mismatch")
    if status == "available" and record["unit"] == "bytes" and not variable and type(value) is not int:
        raise ValueError("Exact sizes and measured byte counts must be integral")
    if record["metric"] in ("classical", "quantum") and record["unit"] in ("bits", "security bits"):
        raise ValueError("Security work needs an explicit model-specific unit")
    method = record["method"]
    for key in ("id", "version", "kind", "scope"):
        if not isinstance(method[key], str) or not method[key]:
            raise ValueError("Method identity and scope must be explicit")
    if record["evidence"]["verification"] not in VERIFICATIONS:
        raise ValueError("Unknown verification claim")
    if not isinstance(method["assumption_ids"], list):
        raise ValueError("Assumption references must be explicit")
    for artifact in record["evidence"]["artifacts"]:
        if not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]):
            raise ValueError("Invalid artifact identity")
    spread = record.get("spread")
    if spread is not None:
        if record["semantics"] not in ("sample-median","sample-median-bytes") or status != "available":
            raise ValueError("Sample spread requires a measured median")
        if spread["kind"] != "sample-IQR" or type(spread["n"]) is not int or spread["n"] < 1:
            raise ValueError("Invalid sample-spread description")
        if not (math.isfinite(spread["low"]) and math.isfinite(spread["high"])
                and 0 <= spread["low"] <= value <= spread["high"]):
            raise ValueError("Inconsistent sample quantiles")
    sample_range = record.get("sample_range")
    if sample_range is not None:
        if status!="available" or record["semantics"]!="empirical-peak" or type(sample_range.get("n")) is not int or sample_range["n"]<1:
            raise ValueError("An observed memory peak needs a sample count")
        if not (type(sample_range["low"]) is int and type(sample_range["high"]) is int
                and 0<=sample_range["low"]<=value==sample_range["high"]):
            raise ValueError("Memory maximum differs from its observed range")
    return record


def comparison_key(record):
    """None means no automatic cross-record comparison is authorized."""
    validate(record)
    profile = record["method"].get("comparison_profile")
    if record["status"] != "available" or not profile:
        return None
    return record["metric"], record["unit"], record["semantics"], profile
