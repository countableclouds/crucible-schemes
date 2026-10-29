#!/usr/bin/env python3
"""Build run-scoped dependencies once. No website credentials or publication."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1];sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c, implementations, orchestration, workflow
from crucible_schemes import shared_dependencies as shared


def required(matrix):
    names = set()
    for row in matrix["include"]:
        definition = c.construction(row["scheme"], row["release"])
        selected = implementations.select(definition, row.get("implementation") or None)
        name = shared.required(row["scheme"], selected["backend"]["kind"])
        if name:names.add(name)
    return sorted(names)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", default=os.environ.get("MEASUREMENT_MATRIX"), required=False)
    parser.add_argument("--output", type=Path, default=ROOT / ".local/shared-dependency-preparation")
    args = parser.parse_args()
    names = required(json.loads(args.matrix))
    args.output.mkdir(parents=True, exist_ok=False)
    timings = orchestration.record()
    status = {"format": "crucible-shared-preparation-v1", "status": "failed", "required": names, "completed": {}, "archive_bytes": {}}
    try:
        with orchestration.phase(timings, "identity_and_toolchain"):
            source, abi = shared.identity(), shared.compatibility()
        base = shared.destination(source);base.mkdir(parents=True, exist_ok=False)
        for name in names:
            recipe = shared.RECIPES[name]
            archive = base / (name + ".tar.gz")
            with orchestration.phase(timings, "download_" + name):
                with urllib.request.urlopen(recipe["url"], timeout=120) as response, archive.open("xb") as stream:
                    shutil.copyfileobj(response, stream)
                if shared.sha(archive) != recipe["archive_sha256"]:raise ValueError("Dependency source archive differs from pin")
            with orchestration.phase(timings, "build_" + name):
                with (args.output / (name + "-build.log")).open("x") as log:
                    subprocess.run([sys.executable, str(ROOT / "scripts" / recipe["builder"]), "--archive", str(archive),
                        "--output", str(base / recipe["directory"])], stdout=log, stderr=subprocess.STDOUT, check=True)
            with orchestration.phase(timings, "pack_" + name):
                digest = shared.pack(base / recipe["directory"], args.output / (name + ".tar.gz"), name, source, abi, timings)
            status["completed"][name] = digest
            status["archive_bytes"][name] = (args.output / (name + ".tar.gz")).stat().st_size
        status["status"] = "complete"
        # Outputs become available only after all requested dependencies succeed.
        if os.environ.get("GITHUB_OUTPUT"):
            with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
                for name in shared.RECIPES:output.write(name + "=" + status["completed"].get(name, "") + "\n")
    finally:
        workflow.write(args.output / "preparation-status.json", status)
        workflow.write(args.output / "preparation-timings.json", timings)


if __name__ == "__main__":main()
