#!/usr/bin/env python3
"""Audit the archive and rebuild the resource data, dashboard and hash manifest."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    subprocess.run([sys.executable, str(ROOT / "scripts/export_resources.py"), "--output", str(out)], check=True)
    subprocess.run([sys.executable, str(ROOT / "scripts/render_resource_dashboard.py"),
                    "--resources", str(out / "resources.json"), "--output", str(out / "dashboard.html")], check=True)
    manifest = {
        "format": "crucible-resource-export-v1",
        "artifact": "resources.json", "sha256": sha(out / "resources.json"),
        "generator": "scripts/export_resources.py", "generator_sha256": sha(ROOT / "scripts/export_resources.py"),
        "scope": "Audited primitive resources; all current configurations on the named reference platform, with separate historical and instrument profiles",
        "regeneration": "python3 scripts/build_reports.py --output NEW_DIRECTORY",
        "build_script_sha256": sha(Path(__file__)),
        "projection_module_sha256": sha(ROOT / "crucible_schemes/projection.py"),
        "dashboard_module_sha256": sha(ROOT / "crucible_schemes/dashboard.py"),
        "coverage_sha256": sha(out / "COVERAGE.md"),
        "dashboard": {"artifact": "dashboard.html", "sha256": sha(out / "dashboard.html"),
                      "generator": "scripts/render_resource_dashboard.py",
                      "generator_sha256": sha(ROOT / "scripts/render_resource_dashboard.py"),
                      "template": "website/resource-dashboard.html", "template_sha256": sha(ROOT / "website/resource-dashboard.html")},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"manifest": str(out / "manifest.json"), "resource_sha256": manifest["sha256"]}))


if __name__ == "__main__":
    main()
