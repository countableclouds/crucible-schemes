#!/usr/bin/env python3
"""Run a fixed catalogue matrix locally; every outcome is retained, no retries.

Native collection and instrumentation are separate phases. The memory phase
uses the binaries built by the native phase. No fixtures or secret keys are
saved. A resume audits completed records and does not retry failed attempts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c, benchmark, memory
from crucible_schemes.evidence import audit_run, compress


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("native", "memory"), required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--oqs", type=Path, required=True)
    parser.add_argument("--sntrup", type=Path, required=True)
    parser.add_argument("--dependencies", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--scheme", help="Optional single-family matrix; otherwise all families")
    args = parser.parse_args()
    rows = []
    for item in c.validate_all():
        if args.scheme and item["scheme"] != args.scheme:
            continue
        definition = c.construction(item["scheme"], item["release"])
        for config in definition["configurations"]:
            rows.append((definition, config))
    if not rows:
        raise ValueError("Empty matrix")
    plan = {"format": "crucible-resource-matrix-v1", "producer_sha256": sha(__file__),
            "profile": "serialized-native-honest-v3", "sampling": {"workers": 5, "warmups": 3, "trials": 20, "memory_trials": 5},
            "massif_trials": 2, "configurations": [x["id"] for _, x in rows],
            "dependencies": {name: sha(getattr(args, name)) for name in ("openssl", "oqs", "sntrup")}}
    output = args.output.resolve()
    if args.phase == "native" and not args.resume:
        output.mkdir(parents=True, exist_ok=False)
        (output / "matrix.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    elif c.read(output / "matrix.json") != plan:
        raise ValueError("Matrix identity changed; choose a new output directory")
    results = []
    for definition, config in rows:
        folder = output / config["id"]
        if args.phase == "native":
            if folder.exists():
                if not args.resume:
                    raise ValueError("Output already exists")
                result = audit_run(folder / "record.json", True)
            else:
                base = ROOT / f"schemes/{definition['scheme']}/constructions/{definition['release']}"
                kind = c.read(base / "backend.json")["kind"]
                dependency = args.oqs if kind == "oqs" else args.sntrup if definition["scheme"] == "sntrup" else args.openssl
                if kind in ("code-research", "frodo-research"):
                    dep_dir = args.dependencies.resolve() / config["id"]
                    dependency = dep_dir / "artifact.json"
                    if not dependency.exists():
                        command = [sys.executable, str(ROOT / "scripts" / ("build_frodo_research.py" if kind == "frodo-research" else "build_code_research.py"))]
                        if kind == "code-research":
                            command.append(definition["scheme"])
                        command.extend(["--configuration", config["id"], "--dependency", str(args.oqs.resolve()), "--output", str(dep_dir)])
                        subprocess.run(command, check=True)
                result = benchmark.run(definition, config, folder, dependency, profile=plan["profile"], **plan["sampling"])
        else:
            audit_run(folder / "record.json", True)
            target = folder / "memory"
            if target.exists():
                if not args.resume:
                    raise ValueError("Memory output already exists")
                result = memory.audit(target / "memory.json")
            else:
                result = memory.collect(folder / "package", folder / "build/build.json", target, trials=plan["massif_trials"])
                for path in sorted(target.glob("*.massif")):
                    compress(path)
                compress(target / "memory.json")
        row = {"scheme": definition["scheme"], "release": definition["release"], "configuration": config["id"], **result}
        # Absolute output paths are already in individual receipts; the matrix
        # progress log retains only compact outcomes.
        row.pop("record", None)
        results.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
    target = output / (args.phase + "-summary.json")
    if target.exists():
        raise ValueError("Completed summary already exists; nothing to resume")
    target.write_text(json.dumps({"matrix_sha256": c.digest(plan), "results": results}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
