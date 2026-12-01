#!/usr/bin/env python3
"""Audit stored research identities without executing any proposal or solver."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "evaluation")]
from crucible_schemes import catalogue as c
from crucible_schemes.research import inventory, audit_attack_run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", help="Repository-relative new run.json to check before catalogue registration")
    parser.add_argument("--attack", help="Repository-relative attack.json for --run")
    args = parser.parse_args()
    if bool(args.run) != bool(args.attack):
        parser.error("Use --run and --attack together")
    if args.run:
        attack_path = c.local_file(ROOT, args.attack)
        attack = c.read(attack_path)
        config = c.select(c.construction(attack["scheme"], attack["release"]), configuration=attack["configuration"])
        print(json.dumps(audit_attack_run(c.local_file(ROOT, args.run), attack_path, config)))
        return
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
                attempts += audit_attack_run(file, path, config)["attempts"]
                runs += 1
    print(json.dumps({"proposals": proposals, "attack_packages": attacks, "runs": runs, "recorded_attempts": attempts,
                      "verification": "Read-only artifact consistency; no code executed and no undisclosed target checked"}))


if __name__ == "__main__":
    main()
