"""Command-line interface; inspection never executes submitted scheme code."""
import argparse
import json
from pathlib import Path
from . import catalogue as c


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("validate")
    sub.add_parser("list")
    for name in ("parameters", "costs", "stage-costs", "prepare"):
        s = sub.add_parser(name); s.add_argument("scheme"); s.add_argument("--release")
        if name in ("costs", "prepare"):
            g = s.add_mutually_exclusive_group(required=True)
            g.add_argument("--configuration"); g.add_argument("--parameters", type=Path)
            if name == "costs": s.add_argument("--exchanges", type=int, default=5)
            else: s.add_argument("--output", type=Path, required=True)
        if name == "stage-costs": s.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    try:
        if a.command == "validate": result = c.validate_all()
        elif a.command == "list": result = c.read(c.ROOT/"catalogue.json")
        else:
            d = c.construction(a.scheme, a.release)
            if a.command == "parameters": result = [{k:x[k] for k in ("id", "alias", "parameters")} for x in d["configurations"]]
            elif a.command in ("costs", "prepare"):
                config=c.select(d, configuration=a.configuration, parameters=c.read(a.parameters) if a.parameters else None)
                if a.command=="costs": result=c.costs(d,config,a.exchanges)
                else:
                    from .materialize import prepare
                    result=prepare(d,config,a.output)
            else:
                route = c.read(c.ROOT/f"schemes/{d['scheme']}/constructions/{d['release']}/stages.json")
                result = {"route_sha256":c.digest(route), "construction":d["release"], "results":[c.costs(d, c.select(d, configuration=x["configuration"])) for x in route["stages"]]}
                a.output.parent.mkdir(parents=True, exist_ok=True)
                with a.output.open("x") as f: json.dump(result, f, indent=2, sort_keys=True); f.write("\n")
                result = {"output": str(a.output), "configurations": len(result["results"])}
        print(json.dumps(result, indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError) as e:
        raise SystemExit("Crucible schemes: " + str(e))
