#!/usr/bin/env python3
"""Standalone draft author workflow. Python standard library + a C compiler."""
import argparse
import json
from pathlib import Path
import sys
from kemkit import contract as c, native, receipts, scaffold


def write_new(path,data):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("x") as f: json.dump(data,f,indent=2,sort_keys=True,allow_nan=False);f.write("\n")


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    init=sub.add_parser("init",help="Create an unimplemented package with honest missing values")
    init.add_argument("destination");init.add_argument("--name",default="New KEM");init.add_argument("--id",default="new-kem")
    val=sub.add_parser("validate",help="Inspect a package without executing its code");val.add_argument("package")
    build=sub.add_parser("build",help="Compile the adapter into the common native runner")
    build.add_argument("package");build.add_argument("--output",required=True)
    for flag in ("include","library","dependency-evidence"): build.add_argument("--"+flag,action="append",default=[])
    run=sub.add_parser("run",help="Execute trusted local code, retain every planned outcome")
    run.add_argument("package");run.add_argument("--build",required=True);run.add_argument("--output",required=True)
    for key,value in (("workers",5),("warmups",25),("trials",200),("memory-trials",5)):run.add_argument("--"+key,type=int,default=value)
    report=sub.add_parser("report",help="Produce observations, evidence coverage and the four-panel preview")
    report.add_argument("package");report.add_argument("--receipt");report.add_argument("--output",required=True)
    audit=sub.add_parser("audit",help="Recompute a recorded run without executing scheme code")
    audit.add_argument("receipt");audit.add_argument("--check-local-artifacts",action="store_true")
    a=p.parse_args()
    if a.command=="init": result=scaffold.create(a.destination,a.name,a.id);print("Created "+str(Path(a.destination).resolve())+" · "+result["package_id"])
    elif a.command=="audit":
        summary=receipts.validate(c.strict_json(a.receipt,128*1024*1024),a.check_local_artifacts)
        complete=sum(x["complete"] for config in summary.values() for x in config["computation"].values())
        print(f"Receipt structure, source binding and summaries verified: {len(summary)} configurations, {complete} complete operation series. This is not independent reproduction.")
    else:
        package=c.load(a.package)
        if a.command=="validate":
            print(json.dumps({"package_id":package["package_id"],"configurations":len(package["configurations"]),"setup_profile_supported":package["native_supported"],"encoding_capacities_runnable":all(x["runnable_lengths"] for x in package["configurations"]),"execution":"No scheme code executed","conformance":"Not assessed"},indent=2))
        elif a.command=="build":
            result=native.build(package,a.output,a.include,a.library,a.dependency_evidence);print("Built "+result["binary"]+" · "+result["binary_sha256"])
        elif a.command=="run":
            if Path(a.output).exists(): raise ValueError("Receipt destination already exists")
            plan=native.sampling(a.workers,a.warmups,a.trials,a.memory_trials)
            result=native.collect(package,c.strict_json(a.build),plan)
            # Preserve failure evidence even when validation rejects it; do not turn
            # an invalid receipt into a published measurement by dropping outcomes.
            write_new(a.output,result);receipts.validate(result,True)
            print("Recorded and checked "+str(Path(a.output).resolve())+" · "+result["sha256"])
        elif a.command=="report":
            from kemkit.report import create
            run=c.strict_json(a.receipt,128*1024*1024) if a.receipt else None
            create(package,run,a.output);print("Report written to "+str(Path(a.output).resolve()))


if __name__=="__main__":
    try: main()
    except (ValueError,OSError,KeyError,TypeError) as e: print("kit: "+str(e),file=sys.stderr);sys.exit(2)
