#!/usr/bin/env python3
"""Create a portable four-view dashboard from the audited resource projection."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from crucible_schemes import catalogue as c


def render(resources, output):
    resources=Path(resources);output=Path(output)
    data = c.read(resources, limit=128_000_000)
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
        for source,target in (("native_evidence","native"),("memory_evidence","memory"),("stack_evidence","stack")):
            for original,projected in zip(row.get(source,[]),result[target]):
                if "environment_observations" in original:projected["environment_observations"]=original["environment_observations"]
    routes = data.get("routes")
    if routes is None:
        routes=[]
        for item in data["coverage"]:
            path = ROOT / f"schemes/{item['scheme']}/constructions/{item['release']}/stages.json"
            route = c.read(path)
            routes.append({"scheme": item["scheme"], "release": item["release"], "sha256": c.digest(route), "stages": route["stages"]})
    bundle = {"format": "crucible-dashboard-v1", "resource_sha256": hashlib.sha256(resources.read_bytes()).hexdigest(),
              "profiles": profiles, "coverage": data["coverage"], "configurations": rows, "routes": routes,
              "implementations": data["implementations"], "implementation_catalogue": data["implementation_catalogue"]}
    for key in ("workflow", "link_mode", "measurement_settings"):
        if key in data:bundle[key]=data[key]
    payload = json.dumps(bundle, separators=(",", ":"), ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    template = (ROOT / "website/resource-dashboard.html").read_text()
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as stream:
        stream.write(template.replace("__RESOURCE_DATA__", payload))
    return {"output": str(output), "configurations": len(rows), "bytes": output.stat().st_size}
