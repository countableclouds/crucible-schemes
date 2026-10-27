#!/usr/bin/env python3
"""Create a portable four-view dashboard from the audited resource projection."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resources", type=Path, default=ROOT / "reports/resources.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = c.read(args.resources, limit=128_000_000)
    profiles = {}; rows = []
    for row in data["configurations"]:
        result = {key: row[key] for key in ("scheme", "release", "configuration", "parameters", "sizes_bytes", "setup", "correctness", "definition")}
        result["native"] = []; result["memory"] = []; result["stack"] = []
        for item in row["native_evidence"]:
            key = item["comparison_profile"]
            profiles[key] = {"kind": "native", **item["profile"], "identified": item["platform_identified"]}
            result["native"].append({key: item[key] for key in ("comparison_profile", "record", "status", "computation", "memory_components", "executable_footprint", "first_call", "initialization_ns", "clock_observations", "implementation", "build_sha256", "package_id")})
        for item in row["memory_evidence"]:
            key = item["comparison_profile"]
            profiles[key] = {"kind": "memory", "method": item["profile"], "environment": item["environment"], "instrument": item["instrument"],
                             "compiler": item["compiler"], "trials": item["trials"], "platform_context": item["platform_context"]}
            result["memory"].append({key: item[key] for key in ("comparison_profile", "record", "operations", "implementation", "build_sha256", "package_id")})
        for item in row.get("stack_evidence", []):
            key = item["comparison_profile"]
            profiles[key] = {"kind": "stack", "method": item["profile"], "environment": item["environment"],
                             "instrument": {"version": "Native 8 MiB stack probe"}, "trials": item["trials"],
                             "compiler": item["compiler"], "platform_context": item["platform_context"]}
            result["stack"].append({key: item[key] for key in ("comparison_profile", "record", "operations", "implementation", "build_sha256", "package_id")})
        rows.append(result)
    routes = []
    for item in data["coverage"]:
        path = ROOT / f"schemes/{item['scheme']}/constructions/{item['release']}/stages.json"
        route = c.read(path)
        routes.append({"scheme": item["scheme"], "release": item["release"], "sha256": c.digest(route), "stages": route["stages"]})
    bundle = {"format": "crucible-dashboard-v1", "resource_sha256": hashlib.sha256(args.resources.read_bytes()).hexdigest(),
              "profiles": profiles, "coverage": data["coverage"], "configurations": rows, "routes": routes,
              "implementations": data["implementations"], "implementation_catalogue": data["implementation_catalogue"]}
    payload = json.dumps(bundle, separators=(",", ":"), ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    template = (ROOT / "website/resource-dashboard.html").read_text()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as output:
        output.write(template.replace("__RESOURCE_DATA__", payload))
    print(json.dumps({"output": str(args.output), "configurations": len(rows), "bytes": args.output.stat().st_size}))


if __name__ == "__main__":
    main()
