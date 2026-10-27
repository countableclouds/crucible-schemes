#!/usr/bin/env python3
"""Collect the bounded-size Massif profile on an existing native matrix."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c, memory
from crucible_schemes.evidence import audit_run, compress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", type=Path)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    plan = c.read(args.matrix / "matrix.json"); results = []
    for ident in plan["configurations"]:
        folder = args.matrix / ident
        audit_run(folder / "record.json", True)
        target = folder / "memory-v2"
        if target.exists():
            if not args.resume:
                raise ValueError("Memory output exists; explicit resume required")
            result = memory.audit(target / "memory.json")
        else:
            result = memory.collect(folder / "package", folder / "build/build.json", target, profile_id="linux-massif-worker-v2")
            for path in sorted(target.glob("*.massif")):
                compress(path)
            compress(target / "memory.json")
        results.append({"configuration": ident, **result})
        print(json.dumps(results[-1], sort_keys=True), flush=True)
    target = args.matrix / "massif-v2-summary.json"
    with target.open("x") as output:
        json.dump({"matrix_sha256": c.digest(plan), "results": results}, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
