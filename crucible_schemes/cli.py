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
    init=sub.add_parser("init");init.add_argument("id");init.add_argument("--name",required=True)
    impl=sub.add_parser("implementations");impl.add_argument("scheme");impl.add_argument("--release")
    reg=sub.add_parser("register-implementation");reg.add_argument("scheme");reg.add_argument("--release");reg.add_argument("--id",required=True)
    reg.add_argument("--backend",type=Path,required=True);reg.add_argument("--make-default",action="store_true")
    cmp=sub.add_parser("compare");cmp.add_argument("--resources",type=Path,default=c.ROOT/"reports/resources.json")
    cmp.add_argument("--left-record",required=True);cmp.add_argument("--right-record",required=True)
    cmp.add_argument("--metrics",nargs="+");cmp.add_argument("--assumption")
    evaluate=sub.add_parser("evaluate",help="Compile a registered implementation, measure selected tuples and generate resource graphs")
    evaluate.add_argument("scheme");evaluate.add_argument("--release");evaluate.add_argument("--implementation")
    selection=evaluate.add_mutually_exclusive_group()
    selection.add_argument("--configuration",action="append");selection.add_argument("--parameters",type=Path,action="append")
    dependency=evaluate.add_mutually_exclusive_group()
    dependency.add_argument("--dependency",type=Path);dependency.add_argument("--dependency-map",type=Path)
    evaluate.add_argument("--memory",choices=("auto","full","rss"),default="auto")
    evaluate.add_argument("--output",type=Path,required=True)
    ref=sub.add_parser("reference-init",help="Establish a new explicit Linux reference-machine profile")
    ref.add_argument("--profile",type=Path,required=True);ref.add_argument("--name",required=True)
    ref.add_argument("--physical-host",type=Path,required=True);ref.add_argument("--cpu",type=int,default=0)
    ref=sub.add_parser("reference-check",help="Check the current machine against an unchanged reference profile")
    ref.add_argument("--profile",type=Path,required=True)
    ref=sub.add_parser("retain-dependency",help="Retain explicit library/header inputs outside temporary storage")
    ref.add_argument("artifact",type=Path);ref.add_argument("--store",type=Path,required=True)
    ref=sub.add_parser("reference-report",help="Re-render retained reference graphs without a measurement worker")
    ref.add_argument("bundle",type=Path);ref.add_argument("--output",type=Path,required=True)
    ref=sub.add_parser("reference-evaluate",help="Measure missing tuples and reuse original audited reference observations")
    ref.add_argument("scheme");ref.add_argument("--release");ref.add_argument("--implementation")
    ref.add_argument("--profile",type=Path,required=True);ref.add_argument("--store",type=Path,required=True)
    ref.add_argument("--output",type=Path,required=True);ref.add_argument("--rerun-reason")
    ref.add_argument("--memory",choices=("rss","full"),default="full")
    choice=ref.add_mutually_exclusive_group()
    choice.add_argument("--configuration",action="append");choice.add_argument("--parameters",type=Path,action="append")
    choice=ref.add_mutually_exclusive_group()
    choice.add_argument("--dependency",type=Path);choice.add_argument("--dependency-map",type=Path)
    feasibility=sub.add_parser("check-feasibility",help="Local Linux capped-worker trials; provisional envelope, no admission decision")
    feasibility.add_argument("scheme");feasibility.add_argument("--release")
    choice=feasibility.add_mutually_exclusive_group(required=True)
    choice.add_argument("--configuration");choice.add_argument("--parameters",type=Path)
    feasibility.add_argument("--implementation");feasibility.add_argument("--dependency",type=Path)
    feasibility.add_argument("--output",type=Path,required=True)
    feasibility.add_argument("--trials",type=int,default=3);feasibility.add_argument("--uid",type=int)
    audited=sub.add_parser("audit-feasibility",help="Read-only consistency audit of capped-worker evidence")
    audited.add_argument("receipt",type=Path)
    rebuild=sub.add_parser("report-evaluation",help="Audit an evaluation bundle and rebuild its graphs without executing scheme code")
    rebuild.add_argument("bundle",type=Path);rebuild.add_argument("--output",type=Path,required=True)
    protocol=sub.add_parser("evaluate-protocol",help="Build and measure an explicit native flow package, including setup and variable lengths")
    protocol.add_argument("package",type=Path);protocol.add_argument("--output",type=Path,required=True)
    for name in ("include","library","dependency-evidence"):
        protocol.add_argument("--"+name,type=Path,action="append",default=[])
    mem=sub.add_parser("memory");mem.add_argument("package");mem.add_argument("--build",required=True);mem.add_argument("--output",required=True);mem.add_argument("--trials",type=int,default=2)
    mem.add_argument("--profile",choices=["linux-massif-worker-v1","linux-massif-worker-v2"],default="linux-massif-worker-v2")
    stk=sub.add_parser("stack");stk.add_argument("package");stk.add_argument("--build",required=True);stk.add_argument("--output",required=True);stk.add_argument("--trials",type=int,default=5)
    aud=sub.add_parser("audit-stack");aud.add_argument("receipt");aud.add_argument("--package")
    aud=sub.add_parser("audit-memory");aud.add_argument("receipt")
    aud=sub.add_parser("audit-run");aud.add_argument("record");aud.add_argument("--check-local-artifacts",action="store_true")
    for name in ("parameters", "costs", "stage-costs", "prepare", "benchmark"):
        s = sub.add_parser(name); s.add_argument("scheme"); s.add_argument("--release")
        if name in ("costs", "prepare", "benchmark"):
            g = s.add_mutually_exclusive_group(required=True)
            g.add_argument("--configuration"); g.add_argument("--parameters", type=Path)
            if name == "costs": s.add_argument("--exchanges", type=int, default=5)
            else:
                s.add_argument("--output", type=Path, required=True)
                s.add_argument("--implementation")
            if name == "benchmark":
                s.add_argument("--dependency",type=Path)
                s.add_argument("--profile", choices=["serialized-native-honest-v1","serialized-native-honest-v2","serialized-native-honest-v3"], default="serialized-native-honest-v3")
                for key,value in (("workers",5),("warmups",3),("trials",20),("memory-trials",5)):
                    s.add_argument("--"+key,type=int,default=value)
        if name == "stage-costs": s.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    try:
        if a.command == "validate": result = c.validate_all()
        elif a.command == "list": result = c.read(c.ROOT/"catalogue.json")
        elif a.command == "init":
            from .scaffold import create
            result=create(a.id,a.name)
        elif a.command=="implementations":
            from .implementations import registry
            index,snapshots=registry(c.construction(a.scheme,a.release),check_sources=False)
            result={"default":index["default"],"implementations":[{"id":s["id"],"sha256":c.digest(s),"label":s["backend"]["label"],"configurations":s["configurations"]} for s in snapshots.values()]}
        elif a.command=="register-implementation":
            from .implementations import register
            result=register(c.construction(a.scheme,a.release),a.id,c.read(a.backend),make_default=a.make_default)
        elif a.command=="compare":
            import hashlib
            from .comparison import compare,DEFAULT_METRICS
            def reference(value):
                path=Path(value)
                return str(path.relative_to(c.ROOT)) if path.is_absolute() else value
            result=compare(c.read(a.resources,limit=128_000_000),reference(a.left_record),reference(a.right_record),a.metrics or DEFAULT_METRICS,a.assumption)
            result["resource_sha256"]=hashlib.sha256(a.resources.read_bytes()).hexdigest()
        elif a.command=="audit-feasibility":
            from .feasibility import audit
            result=audit(a.receipt)
        elif a.command in ("reference-init","reference-check","reference-evaluate","reference-report","retain-dependency"):
            from . import reference
            if a.command=="reference-init":
                result=reference.initialize(a.profile,a.name,c.read(a.physical_host),a.cpu)
            elif a.command=="reference-check":
                profile=reference.load_profile(a.profile)
                with reference.pinned(profile["cpu"]): observations=reference.check(profile)
                result={"status":"matches","profile_sha256":profile["sha256"],"observations":observations}
            elif a.command=="retain-dependency":
                result=reference.freeze_dependency(a.artifact,a.store)
            elif a.command=="reference-report":
                result=reference.rebuild(a.bundle,a.output)
            else:
                result=reference.evaluate(a.scheme,a.output,store=a.store,profile_path=a.profile,
                    release=a.release,implementation=a.implementation,configurations=a.configuration,
                    parameters=[c.read(p) for p in a.parameters] if a.parameters else None,
                    dependency=a.dependency,dependency_map=a.dependency_map,memory_mode=a.memory,rerun_reason=a.rerun_reason)
                if result["status"]=="incomplete":
                    print(json.dumps(result,indent=2,sort_keys=True));raise SystemExit(2)
        elif a.command=="check-feasibility":
            from .feasibility import evaluate as check_feasibility
            definition=c.construction(a.scheme,a.release)
            record=check_feasibility(definition,c.select(definition,configuration=a.configuration,
                parameters=c.read(a.parameters) if a.parameters else None),a.output,
                dependency=a.dependency,implementation=a.implementation,trials=a.trials,uid=a.uid)
            result={"status":record["status"],"receipt":str(a.output.resolve()/"feasibility.json"),
                    "scope":record["scope"]}
        elif a.command=="evaluate":
            import sys
            from .workflow import evaluate
            result=evaluate(a.scheme,a.output,release=a.release,implementation=a.implementation,
                configurations=a.configuration,parameters=[c.read(p) for p in a.parameters] if a.parameters else None,
                dependency=a.dependency,dependency_map=a.dependency_map,memory_mode=a.memory,
                progress=lambda row:print(json.dumps(row,sort_keys=True),file=sys.stderr,flush=True))
            print(json.dumps(result,indent=2,sort_keys=True))
            if result["status"]=="incomplete":raise SystemExit(2)
            return
        elif a.command=="report-evaluation":
            from .workflow import rebuild
            result=rebuild(a.bundle,a.output)
        elif a.command=="evaluate-protocol":
            from .protocol_workflow import evaluate
            result=evaluate(a.package,a.output,a.include,a.library,a.dependency_evidence)
            print(json.dumps(result,indent=2,sort_keys=True))
            if result["status"]=="incomplete":raise SystemExit(2)
            return
        elif a.command=="memory":
            from .memory import collect
            result=collect(a.package,a.build,a.output,a.trials,profile_id=a.profile)
        elif a.command=="stack":
            from .stack import collect
            result=collect(a.package,a.build,a.output,a.trials)
        elif a.command=="audit-stack":
            from .stack import audit
            result=audit(a.receipt,package_path=a.package)
        elif a.command=="audit-memory":
            from .memory import audit
            result=audit(a.receipt)
        elif a.command=="audit-run":
            from .evidence import audit_run
            result=audit_run(a.record,a.check_local_artifacts)
        else:
            d = c.construction(a.scheme, a.release)
            if a.command == "parameters": result = [{k:x[k] for k in ("id", "alias", "parameters")} for x in d["configurations"]]
            elif a.command in ("costs", "prepare", "benchmark"):
                config=c.select(d, configuration=a.configuration, parameters=c.read(a.parameters) if a.parameters else None)
                if a.command=="costs": result=c.costs(d,config,a.exchanges)
                elif a.command=="prepare":
                    from .materialize import prepare
                    result=prepare(d,config,a.output,implementation=a.implementation)
                else:
                    from .benchmark import run
                    result=run(d,config,a.output,a.dependency,workers=a.workers,warmups=a.warmups,trials=a.trials,memory_trials=a.memory_trials,profile=a.profile,implementation=a.implementation)
            else:
                route = c.read(c.ROOT/f"schemes/{d['scheme']}/constructions/{d['release']}/stages.json")
                result = {"route_sha256":c.digest(route), "construction":d["release"], "results":[c.costs(d, c.select(d, configuration=x["configuration"])) for x in route["stages"]]}
                a.output.parent.mkdir(parents=True, exist_ok=True)
                with a.output.open("x") as f: json.dump(result, f, indent=2, sort_keys=True); f.write("\n")
                result = {"output": str(a.output), "configurations": len(result["results"])}
        print(json.dumps(result, indent=2, sort_keys=True))
        if a.command in ("check-feasibility", "audit-feasibility") and result['status'] not in ('observed-pass','consistent-observed-pass'):
            raise SystemExit(1)
    except (ValueError, KeyError, TypeError, OSError) as e:
        raise SystemExit("Crucible schemes: " + str(e))
