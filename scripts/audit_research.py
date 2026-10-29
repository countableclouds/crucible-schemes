#!/usr/bin/env python3
"""Audit stored research identities without executing any proposal or solver."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "evaluation")]
from crucible_schemes import catalogue as c
from crucible_schemes.evidence import audit_package_binding
from crucible_security import assurance, model as security_model
from kemkit import contract


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(base, entries):
    seen = set()
    for entry in entries:
        file = c.local_file(base, entry["path"])
        if entry["path"] in seen or sha(file) != entry["sha256"]:
            raise ValueError("Changed or repeated research artifact: " + str(file))
        seen.add(entry["path"])


def audit_justifications(root=ROOT):
    note_index = c.read(root / "research/justifications/index.json")
    if note_index["format"] != "crucible-justification-notes-v1":
        raise ValueError("Unknown justification-note index")
    note_bundle = c.read(c.local_file(root, note_index["bundle"]))
    checked = assurance.validate(note_bundle, root)
    if c.digest(note_bundle) != note_index["bundle_sha256"]:
        raise ValueError("Changed justification-note bundle")
    seen_notes = set()
    for entry in note_index["notes"]:
        if entry["id"] in seen_notes:
            raise ValueError("Duplicate justification note")
        seen_notes.add(entry["id"])
        note = checked["claims"][entry["claim"]["id"]]
        about = checked["nodes"][entry["about"]["id"]]
        # An evidence-about link is not a logical premise. A critique need
        # not assume its subject is true, and survives that subject's rejection.
        same_scope = (note["target"] == about["target"] if "target" in about else
                      note["target"]["protocol_sha256"] in about["scope"]["protocols"])
        if (assurance.ref(note) != entry["claim"] or assurance.ref(about) != entry["about"]
                or note["id"] != entry["id"] or note["kind"] != "qualitative-claim" or not same_scope
                or entry["relation"] not in {"explains", "supports", "challenges", "reproduces"}
                or note["payload"].get("about") != entry["about"]
                or note["payload"].get("relation") != entry["relation"]
                or note["derivation"]["argument"] != entry["body"]):
            raise ValueError("Justification note lost its exact subject binding")
        security_model.check_pin(entry["body"], root)
    return len(seen_notes)


def main():
    inventory(ROOT / "upstream", c.read(ROOT / "upstream/SNAPSHOT.json")["files"])
    proposals = 0
    for item in c.read(ROOT / "research/proposals/index.json")["proposals"]:
        path = c.local_file(ROOT, item["manifest"])
        archive = c.read(path)
        inventory(path.parent, archive["files"])
        if item["id"] != archive["id"] or c.digest(c.read(path.parent / "specification.json")) != archive["canonical_specification_sha256"]:
            raise ValueError("Proposal identity mismatch")
        proposals += 1
    attacks = runs = attempts = 0
    for item in c.read(ROOT / "catalogue.json")["packages"]:
        family = c.family(item["id"])
        for reference in family.get("attacks", []):
            path = c.local_file(ROOT / "schemes" / item["id"], reference)
            attack = c.read(path)
            if attack["scheme"] != item["id"]:
                raise ValueError("Attack family mismatch")
            config = c.select(c.construction(attack["scheme"], attack["release"]), configuration=attack["configuration"])
            inventory(path.parent, attack["files"])
            attacks += 1
            for run_path in attack.get("runs", []):
                file = c.local_file(ROOT, run_path)
                run = c.read(file)
                for field in ("scheme", "release", "configuration", "game"):
                    if run[field] != attack[field]:
                        raise ValueError("Attack run is scoped to a different target")
                inventory(file.parent, c.read(file.parent / "archive.json")["files"])
                if run["attack_sha256"] != sha(path.parent / "solve.py"):
                    raise ValueError("Attack source mismatch")
                for key, name in (("checker_sha256", "reproduce_hqc_attack.py"),
                                  ("generator_source_sha256", "public_game_worker.c")):
                    if run[key] != sha(file.parent / "producer" / name):
                        raise ValueError("Run producer mismatch")
                package = contract.load(file.parent / "package")
                bound = audit_package_binding(package, c.read(file.parent / "package/specification.txt"))
                if bound["id"] != config["id"]:
                    raise ValueError("Attack generator uses a different construction")
                if [x["trial"] for x in run["attempts"]] != list(range(3)):
                    raise ValueError("This demonstration requires all three planned attempts")
                for row in run["attempts"]:
                    if row["status"] not in ("recovered", "failed", "timeout", "generation-error"):
                        raise ValueError("Unknown attack outcome")
                    if "public_artifact" in row:
                        public_path = c.local_file(file.parent, row["public_artifact"])
                        if sha(public_path) != row["public_sha256"]:
                            raise ValueError("Public challenge artifact changed")
                        public = c.read(public_path)
                        if set(public) != {"scheme_id", "version", "profile_id", "configuration", "parameters", "public_key", "ciphertext"}:
                            raise ValueError("Unexpected fields in the saved public input")
                        if (public["configuration"] != config["id"] or public["scheme_id"] != attack["scheme"]
                                or public["version"] != attack["release"] or c.canonical(public["parameters"]) != c.canonical(config["parameters"])):
                            raise ValueError("Public challenge scope mismatch")
                        for kind in ("public_key", "ciphertext"):
                            if len(bytes.fromhex(public[kind])) != config["sizes"][kind]:
                                raise ValueError("Public challenge length mismatch")
                    elif row["status"] != "generation-error":
                        raise ValueError("Missing public input")
                    attempts += 1
                runs += 1
    notes = audit_justifications()
    print(json.dumps({"proposals": proposals, "attack_packages": attacks, "runs": runs, "recorded_attempts": attempts,
                      "justification_notes": notes,
                      "verification": "Read-only artifact consistency; no submitted code executed and no undisclosed target checked"}))


if __name__ == "__main__":
    main()
