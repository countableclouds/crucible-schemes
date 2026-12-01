"""Read-only research evidence checks. Hashes do not establish execution or cost."""
import hashlib
from pathlib import Path

from . import catalogue as c
from .evidence import audit_package_binding
from .runners import kit


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(base, entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= 1000:
        raise ValueError("An artifact inventory must contain 1..1000 files")
    seen = {}
    for entry in entries:
        if not isinstance(entry, dict) or not {"path", "sha256"} <= set(entry) or set(entry) - {"path", "sha256", "bytes"}:
            raise ValueError("An artifact requires its exact relative path and SHA-256")
        file = c.local_file(base, entry["path"])
        if "bytes" in entry and (type(entry["bytes"]) is not int or entry["bytes"] != file.stat().st_size):
            raise ValueError("Artifact byte count mismatch")
        if entry["path"] in seen or sha(file) != entry["sha256"]:
            raise ValueError("Changed or repeated research artifact: " + str(file))
        seen[entry["path"]] = entry["sha256"]
    return seen


def public_transcript(public, attack, config):
    if set(public) != {"scheme_id", "version", "profile_id", "configuration", "parameters", "public_key", "ciphertext"}:
        raise ValueError("Unexpected fields in the saved public input")
    if (public["configuration"] != config["id"] or public["scheme_id"] != attack["scheme"]
            or public["version"] != attack["release"] or public["profile_id"] != config.get("alias", config["id"])
            or c.canonical(public["parameters"]) != c.canonical(config["parameters"])):
        raise ValueError("Public challenge scope mismatch")
    for kind in ("public_key", "ciphertext"):
        value = public[kind]
        if (not isinstance(value, str) or len(value) != 2 * config["sizes"][kind]
                or any(ch not in "0123456789abcdefABCDEF" for ch in value)):
            raise ValueError("Public challenge length or hexadecimal encoding mismatch")


def audit_attack_run(path, attack_path, config):
    path, attack_path = Path(path), Path(attack_path)
    attack, run = c.read(attack_path), c.read(path)
    if attack.get("format") != "crucible-attack-package-v1":
        raise ValueError("Unknown attack package format")
    for field in ("scheme", "release", "configuration", "game"):
        if run[field] != attack[field]:
            raise ValueError("Attack run is scoped to a different target")
    archive = inventory(path.parent, c.read(path.parent / "archive.json")["files"])
    if archive.get(path.name) != sha(path):
        raise ValueError("The archive must bind the run record itself")
    source = inventory(attack_path.parent, attack["files"])
    version = run.get("format")
    if version == "crucible-attack-run-v1":
        # This original demonstration had a fixed, predeclared three-trial plan.
        # Do not reinterpret its hashes or silently loosen it to the new format.
        if attack["scheme"] != "hqc" or attack["id"] != "weight-one-recovery-v1":
            raise ValueError("Unknown legacy demonstration; use attack-run-v2 for new runs")
        if run["attack_sha256"] != source.get("solve.py"):
            raise ValueError("Attack source mismatch")
        for key, name in (("checker_sha256", "reproduce_hqc_attack.py"),
                          ("generator_source_sha256", "public_game_worker.c")):
            if run[key] != archive.get("producer/" + name):
                raise ValueError("Run producer mismatch")
        planned, package_name, profile = 3, "package", "serialized-native-honest-v1"
    elif version == "crucible-attack-run-v2":
        planned = run.get("planned_attempts")
        if type(planned) is not int or not 1 <= planned <= 10000:
            raise ValueError("Declare a bounded, positive attempt count")
        if inventory(attack_path.parent, run["attack_files"]) != source:
            raise ValueError("Run must bind every declared attack file, including dependencies")
        producers = inventory(path.parent, run["producer_files"])
        if any(archive.get(name) != digest for name, digest in producers.items()):
            raise ValueError("Run producers must be included in its archive")
        package_name, profile = run["package"], run["runner_profile"]
        if not isinstance(package_name, str):
            raise ValueError("A relative package directory is required")
        for field in ("environment", "timing_scope", "limitations"):
            if not isinstance(run.get(field), str) or not run[field].strip() or len(run[field]) > 4000:
                raise ValueError("Describe the environment, timing scope and limitations (unknown is allowed)")
    else:
        raise ValueError("Unknown attack run format")
    # Resolve a regular file first so a package cannot escape the archive.
    package_root = c.local_file(path.parent, package_name + "/scheme.json").parent
    contract, _, _ = kit(profile)
    package = contract.load(package_root)
    bound = audit_package_binding(package, c.read(package_root / "specification.txt"))
    if bound["id"] != config["id"]:
        raise ValueError("Attack generator uses a different construction")
    # Bind all retained package bytes, not only the fields contract.load uses.
    for file in package_root.rglob("*"):
        if file.is_file() and archive.get(file.relative_to(path.parent).as_posix()) != sha(file):
            raise ValueError("Package file missing from the run archive")
    attempts = run["attempts"]
    if (not isinstance(attempts, list) or len(attempts) != planned
            or any(not isinstance(row, dict) or type(row.get("trial")) is not int or row["trial"] != index for index, row in enumerate(attempts))):
        raise ValueError("Record every planned attempt once, in order, including failures and interruptions")
    for row in attempts:
        allowed = {"recovered", "failed", "timeout", "generation-error"}
        if version == "crucible-attack-run-v2":
            allowed.add("not-run")
        if not isinstance(row.get("status"), str) or row["status"] not in allowed:
            raise ValueError("Unknown attack outcome")
        if row["status"] == "not-run" and (not isinstance(row.get("reason"), str) or not row["reason"].strip()):
            raise ValueError("Explain an unattempted trial")
        if "wall_ns" in row and (type(row["wall_ns"]) is not int or row["wall_ns"] < 0):
            raise ValueError("Elapsed time must be nonnegative integer nanoseconds")
        if "public_artifact" in row:
            public_path = c.local_file(path.parent, row["public_artifact"])
            if sha(public_path) != row["public_sha256"] or archive.get(row["public_artifact"]) != row["public_sha256"]:
                raise ValueError("Public input changed or is missing from the archive")
            public_transcript(c.read(public_path), attack, config)
        elif row["status"] not in {"generation-error", "not-run"}:
            raise ValueError("Missing original public input")
    return {"attempts": len(attempts), "format": version,
            "verification": "Artifact consistency only; execution, recovered secrets and resource reports are not independently verified"}
