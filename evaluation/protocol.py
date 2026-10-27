#!/usr/bin/env python3
"""Executable protocol authoring and read-only receipt inspection."""
import argparse
import json
from pathlib import Path
from kemkit import contract as c
from protocolkit import model,native,trace,starter

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="command",required=True)
    for name in ("init","validate","costs","build","run","report"):
        p=sub.add_parser(name);p.add_argument("package")
        if name in ("build","run","report"): p.add_argument("--output",required=True)
        if name=="build":
            p.add_argument("--include",action="append",default=[]);p.add_argument("--library",action="append",default=[]);p.add_argument("--dependency-evidence",action="append",default=[])
        if name=="run": p.add_argument("--build",required=True);p.add_argument("--trials",type=int,default=30)
        if name=="report": p.add_argument("--receipt");p.add_argument("--warm-receipt")
    p=sub.add_parser("audit");p.add_argument("receipt");p.add_argument("--check-local-artifacts",action="store_true")
    a=parser.parse_args()
    if a.command=="init":
        p=c.load(a.package);file=p["root"]/"protocol.json"
        with file.open("x") as f: json.dump(starter.kem_protocol(p),f,indent=2);f.write("\n")
        model.load(a.package);print("Created executable KEM flow:",file);return
    if a.command=="audit":
        s=trace.validate(c.strict_json(a.receipt,128*1024*1024),a.check_local_artifacts)
        print(json.dumps({"verified_scenarios":sum(len(v) for v in s.values()),"complete":all(x["complete"] for v in s.values() for x in v.values())}));return
    p=model.load(a.package)
    if a.command=="validate":
        from protocolkit.report import validate_profile
        validate_profile(p);print(json.dumps({"protocol_id":p["protocol_id"],"configurations":len(p["configurations"]),"flows":[f["id"] for f in p["flows"]],"execution":"not run"}));return
    if a.command=="costs":
        print(json.dumps({cfg["id"]:{f["id"]:trace.static_cost(p,cfg,f) for f in p["flows"]} for cfg in p["configurations"]},indent=2));return
    if a.command=="build":
        b=native.build(p,a.output,a.include,a.library,a.dependency_evidence);print(json.dumps({"binary_sha256":b["binary_sha256"],"build":str(Path(a.output)/"build.json")}));return
    if a.command=="run":
        model.require(not Path(a.output).exists(),"Choose a new receipt path")
        r=trace.collect(p,c.strict_json(a.build,16*1024*1024),a.trials)
        with Path(a.output).open("x") as f: json.dump(r,f,indent=2,sort_keys=True);f.write("\n")
        print(json.dumps({"sha256":r["sha256"],"attempts":len(r["attempts"]),"output":a.output}));return
    from protocolkit import report
    report.create(p,c.strict_json(a.receipt,128*1024*1024) if a.receipt else None,a.output,c.strict_json(a.warm_receipt,128*1024*1024) if a.warm_receipt else None)

if __name__=="__main__":
    try: main()
    except (ValueError,KeyError,TypeError,OSError) as exc: raise SystemExit("Protocol kit: "+str(exc))
