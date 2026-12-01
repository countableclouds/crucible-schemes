"""Memory-policy checks shared by the reference worker and its graph projection."""
import re


def usable_ram_bytes(value):
    match=re.fullmatch(r"MemTotal:\s+([1-9][0-9]*) kB",str(value))
    if not match:raise ValueError("Missing or malformed Linux usable-memory observation")
    return int(match[1])*1024


def check_reference_memory(reference, observed):
    policy=reference.get("memory")
    if (not isinstance(policy,dict) or policy.get("usable_ram_tolerance_bytes")!=1024*1024
            or type(policy.get("baseline_usable_ram_bytes")) is not int
            or policy["baseline_usable_ram_bytes"]<=0):
        raise ValueError("Unknown reference memory policy")
    if abs(observed-policy["baseline_usable_ram_bytes"])>policy["usable_ram_tolerance_bytes"]:
        raise ValueError("Reference usable RAM changed beyond the boot-reservation tolerance")
