"""Companion stack instrument, preserving the original native timing producer."""
import hashlib
import json
from pathlib import Path
from . import catalogue as c
from .evidence import json_from
from .runners import kit_for_build

CODE_ROOT = Path(__file__).resolve().parents[1]
PROFILES = {name:CODE_ROOT / ("profiles/"+name+".json") for name in
            ("native-stack-watermark-8m-v1", "native-stack-watermark-8m-v2")}


def profile_for(native):
    name="native-stack-watermark-8m-v2" if native.HERE.name=="native_v3" else "native-stack-watermark-8m-v1"
    return c.read(PROFILES[name])


def commands(base, directory, source):
    """Recompile the same units, replacing only the declared probe source."""
    old = Path(base["binary"]).parent
    result = []
    for index, command in enumerate(base["commands"]):
        mapped = []
        for item in command:
            p = Path(item)
            if p.parent == old and (p.suffix in (".o", ".d") or item == base["binary"]):
                item = str(directory / p.name)
            mapped.append(item)
        if index == 0:
            mapped[mapped.index("-c") + 1] = str(source)
        result.append(mapped)
    return result


def collect(package_path, build_path, output, trials=5):
    if type(trials) is not int or not 2 <= trials <= 20:
        raise ValueError("Stack trials must be 2..20")
    base = c.read(build_path); contract, native, receipts = kit_for_build(base)
    package = contract.load(package_path); receipts.build_record(base, package["package_id"], True)
    profile = profile_for(native); source = c.local_file(CODE_ROOT, profile["instrument_source"])
    if contract.file_hash(source) != profile["instrument_sha256"]:
        raise ValueError("Stack instrument source changed")
    out = Path(output).resolve(); out.mkdir(parents=True, exist_ok=False)
    build_dir = out / "build"; build_dir.mkdir()
    if native.run_command(["cc", "--version"], build_dir).decode().strip() != base["compiler"]:
        raise ValueError("Compiler differs from the native build")
    invocations = commands(base, build_dir, source)
    for command in invocations:
        native.run_command(command, build_dir)
    binary = build_dir / Path(base["binary"]).name
    probe = json.loads(native.run_command([binary, "probe-check"], build_dir))
    if probe.get("event") != "probe-check" or probe["stack_probe_bytes"] < probe["stack_control_bytes"] + 12000:
        raise ValueError("Stack control failed")
    build = {"base_build": base, "commands": invocations, "binary": str(binary),
             "binary_sha256": contract.file_hash(binary), "probe_check": probe,
             "instrument_sha256": profile["instrument_sha256"]}
    rows = []
    for config in package["configurations"]:
        for operation in contract.OPERATIONS:
            for trial in range(trials):
                state, payload = native.worker(base["binary"], package["root"], ["fixture", config["id"], operation])
                row = {"configuration": config["id"], "operation": operation, "trial": trial,
                       "fixture_outcome": state, "status": "not-run", "numeric_outcome": []}
                if state["status"] == "complete":
                    outcome, raw = native.worker(str(binary), package["root"], ["stack", config["id"], operation], payload)
                    events, invalid = native.parse_output(raw)
                    good = outcome["status"] == "complete" and not invalid and len(events) == 1 and events[0]["status"] == 0 and events[0]["lengths_valid"] and events[0]["agreement"] is not False
                    row.update({"status": "measured" if good else "error", "worker_outcome": outcome,
                                "numeric_outcome": events if not invalid else []})
                del payload
                rows.append(row)
    receipts.build_record(base, package["package_id"], True)
    if contract.file_hash(binary) != build["binary_sha256"]:
        raise ValueError("Instrument binary changed")
    record = {"format": "crucible-stack-run-v1", "profile": profile, "profile_sha256": c.digest(profile),
              "package_id": package["package_id"], "build": build, "environment": native.host(),
              "producer_sha256": contract.file_hash(__file__), "trials": trials,
              "configurations": [x["id"] for x in package["configurations"]], "attempts": rows}
    record["sha256"] = c.digest(record)
    (out / "stack.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return audit(out / "stack.json", package_path=package_path)


def audit(path, package_path=None):
    path = Path(path); record = json_from(path)
    if record["format"] != "crucible-stack-run-v1" or c.digest({k:v for k,v in record.items() if k != "sha256"}) != record["sha256"]:
        raise ValueError("Stack record identity mismatch")
    profile = record["profile"]
    if profile.get("id") not in PROFILES or profile != c.read(PROFILES[profile["id"]]) or c.digest(profile) != record["profile_sha256"]:
        raise ValueError("Stack profile mismatch")
    source = c.local_file(CODE_ROOT, profile["instrument_source"])
    if hashlib.sha256(source.read_bytes()).hexdigest() != profile["instrument_sha256"]:
        raise ValueError("Stack source mismatch")
    ancestor=c.local_file(CODE_ROOT,profile["ancestor_source"])
    if hashlib.sha256(ancestor.read_bytes()).hexdigest()!=profile["ancestor_sha256"] or source.read_bytes()!=ancestor.read_bytes().replace(b"capacity=1024*1024;",b"capacity=8*1024*1024;"):
        raise ValueError("Stack instrument differs from its declared single change")
    base = record["build"]["base_build"]; contract, native, receipts = kit_for_build(base)
    if profile != profile_for(native):
        raise ValueError("Stack profile differs from the native runner revision")
    if native.HERE.name=="native_v3" and record["environment"].get("rss_method")!=native.rss_method(base["os"]):
        raise ValueError("Stack RSS method differs from the platform profile")
    receipts.build_record(base, record["package_id"], False)
    if record["environment"]["os"]!=base["os"] or record["environment"]["architecture"]!=base["architecture"]:
        raise ValueError("Stack build and run platforms differ")
    package_path=Path(package_path) if package_path is not None else path.parent.parent/"package"
    package = contract.load(package_path)
    from .evidence import audit_package_binding
    selected = audit_package_binding(package, c.read(package_path/"specification.txt"))
    if package["package_id"] != record["package_id"] or record["configurations"] != [selected["id"]]:
        raise ValueError("Stack configuration binding mismatch")
    build = record["build"]; probe = build["probe_check"]
    # Absolute source roots can differ on another machine. Preserve the recorded
    # instrument path but verify that every other compilation argument is fixed.
    instrument_path = Path(build["commands"][0][build["commands"][0].index("-c") + 1])
    if build["commands"] != commands(base, Path(build["binary"]).parent, instrument_path) or build["instrument_sha256"] != profile["instrument_sha256"]:
        raise ValueError("Stack build differs from declared native units")
    if probe["event"] != "probe-check" or probe["stack_probe_bytes"] < probe["stack_control_bytes"] + 12000:
        raise ValueError("Stack calibration failed")
    trials = record["trials"]
    if type(trials) is not int or not 2 <= trials <= 20:
        raise ValueError("Invalid stack sampling plan")
    expected = [(selected["id"], op, n) for op in contract.OPERATIONS for n in range(trials)]
    if [(x["configuration"], x["operation"], x["trial"]) for x in record["attempts"]] != expected:
        raise ValueError("Incomplete stack schedule")
    config = package["configurations"][0]
    for row in record["attempts"]:
        receipts.outcome(row["fixture_outcome"])
        if row["status"] not in ("measured", "error", "not-run"):
            raise ValueError("Unknown stack outcome")
        if (row["status"] == "not-run") != (row["fixture_outcome"]["status"] != "complete"):
            raise ValueError("Stack attempt disagrees with fixture outcome")
        if "worker_outcome" in row:
            receipts.outcome(row["worker_outcome"])
        if row["status"] == "measured":
            if row["worker_outcome"]["status"] != "complete" or len(row["numeric_outcome"]) != 1:
                raise ValueError("Measured stack needs a complete worker")
            event = native.numeric_event(row["numeric_outcome"][0]); op = row["operation"]
            if event["event"] != "memory" or event["status"] != 0 or not event["lengths_valid"] or event["agreement"] is False or not 0 < event["stack_watermark_bytes"] < profile["stack_capacity_bytes"]:
                raise ValueError("Invalid successful stack observation")
            receipts.capacities(config, event, op); receipts.agreement(event, op)
            covered = ("public_key", "private_key") if op == "keygen" else ("public_key", "ciphertext", "shared_secret") if op == "encapsulate" else ("private_key", "ciphertext", "shared_secret")
            if any(not contract.check_length(config["lengths"][name], event["lengths"][name]) for name in covered):
                raise ValueError("Stack observation has wrong encoded lengths")
    operations = {}
    for op in contract.OPERATIONS:
        measured = [x["numeric_outcome"][0]["stack_watermark_bytes"] for x in record["attempts"] if x["operation"] == op and x["status"] == "measured"]
        operations[op] = {"planned": trials, "measured": len(measured), "max_observed_bytes": max(measured, default=None)}
    return {"attempts": len(expected), "measured": sum(x["measured"] for x in operations.values()), "operations": operations,
            "verification": "Offline consistency check; not independent reproduction"}
