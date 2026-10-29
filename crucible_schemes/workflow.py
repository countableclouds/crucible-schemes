"""Standard implementation -> immutable local evidence -> portable resource graphs.

Only evaluate() executes submitted native code. Rebuild/audit are read-only with
respect to execution; a new report directory never replaces the original run.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess

from . import catalogue as c, benchmark, implementations, projection, dashboard
from .evidence import audit_run, compress, json_from
from . import memory, stack
from . import orchestration

FORMAT = "crucible-evaluation-plan-v1"
SAMPLING = {"workers": 5, "warmups": 3, "trials": 20, "memory_trials": 5}
CODE_ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value, *, exclusive=True):
    with Path(path).open("x" if exclusive else "w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def choose(definition, configurations=None, parameters=None):
    """Stage order is the default; explicit tuples need not be on that route."""
    if configurations and parameters:
        raise ValueError("Select configurations or parameter tuples, not both")
    original=c.read(implementations.base(definition,c.ROOT)/"stages.json")
    if configurations:
        rows=[c.select(definition,configuration=x) for x in configurations]
    elif parameters:
        rows=[c.select(definition,parameters=x) for x in parameters]
    else:
        rows=[c.select(definition,configuration=x["configuration"]) for x in original["stages"]]
    if not rows:
        raise ValueError("Select at least one configuration or define a stage route")
    unique={row["id"]:row for row in rows}
    route={"format":"crucible-evaluation-route-v1", "source_route_sha256":c.digest(original),
           "selection":"explicit" if configurations or parameters else "declared-stage-route",
           "stages":[{"configuration":row["id"]} for row in rows]}
    return list(unique.values()),route


def instruments(mode):
    if mode not in ("auto", "full", "rss"):
        raise ValueError("Memory mode must be auto, full or rss")
    native=platform.system() in ("Darwin","Linux")
    massif=platform.system()=="Linux" and shutil.which("valgrind") is not None
    if mode=="full" and not (native and massif):
        raise ValueError("Full memory collection requires Linux, Clang and Valgrind; use auto on other supported hosts")
    return {
        "stack":{"enabled":native and mode!="rss", "reason":"Only process RSS requested" if mode=="rss" else "Companion stack probe requires Darwin or Linux" if not native else None, "trials":5},
        "massif":{"enabled":massif and mode!="rss", "reason":"Only process RSS requested" if mode=="rss" else "Tracked heap + stack requires Linux with Valgrind" if not massif else None, "trials":2},
    }


def dependencies(rows, snapshot, dependency=None, dependency_map=None):
    if dependency is not None and dependency_map is not None:
        raise ValueError("Use one shared dependency or an exact configuration dependency map")
    paths={row["id"]:Path(dependency).resolve() if dependency is not None else None for row in rows}
    if dependency_map is not None:
        source=Path(dependency_map).resolve();mapping=c.read(source)
        if not isinstance(mapping,dict) or set(mapping)!=set(paths):
            raise ValueError("Dependency map must name exactly the selected configuration hashes")
        for key,value in mapping.items():
            if value is not None and (not isinstance(value,str) or not value):
                raise ValueError("Dependency map values must be paths or null for self-contained code")
            paths[key]=(source.parent/value).resolve() if value is not None else None
    identities={}
    for row in rows:
        path=paths[row["id"]]
        _,libraries,_=benchmark.dependency_inputs(path,row,snapshot["backend"])
        identities[row["id"]]={"record_sha256":sha(path) if path else None,
            "libraries":[{"sha256":sha(p),"bytes":p.stat().st_size} for p in libraries]}
    return paths,identities


def _record_error(out, relative, error):
    target=out/relative;target.parent.mkdir(parents=True,exist_ok=True)
    write(target,{"status":"failed","error_type":type(error).__name__,"message":str(error)[:8000]})
    return {"status":"failed","detail":relative}


def evaluate(scheme, output, *, release=None, implementation=None, configurations=None,
             parameters=None, dependency=None, dependency_map=None, memory_mode="auto",
             progress=None, supporting_evidence=None):
    definition=c.construction(scheme,release)
    rows,route=choose(definition,configurations,parameters)
    snapshot=implementations.select(definition,implementation)
    for row in rows:
        implementations.select(definition,snapshot["id"],configuration=row["id"])
        if (row["setup"].get("kind") not in ("none","fixed-built-in") or row["setup"].get("delivery_bytes")!=0
                or any(type(v) is not int or v<0 for v in row["sizes"].values())):
            raise ValueError("This workflow requires fixed KEM encodings without separately delivered setup; use evaluate-protocol for an explicit flow package")
    paths,dependency_ids=dependencies(rows,snapshot,dependency,dependency_map)
    probes=instruments(memory_mode)
    # Capture original supporting receipts before collection. Retention is not
    # a new verification claim, and never regenerates missing test outcomes.
    support={}
    for name,path in (supporting_evidence or {}).items():
        c.slug(name)
        support["support/"+name]=Path(path).read_bytes()
    plan={"format":FORMAT,"scheme":scheme,"release":definition["release"],
          "definition_sha256":c.digest(definition),"implementation":snapshot,
          "configurations":rows,"route":route,"dependencies":dependency_ids,
          "profile":"serialized-native-honest-v3","sampling":SAMPLING,
          "memory_mode":memory_mode,"instruments":probes,
          "producer_sha256":sha(__file__)}
    if support:
        plan["supporting_evidence"]=[{"path":name,"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)}
                                    for name,raw in sorted(support.items())]
    plan["sha256"]=c.digest(plan)
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    declaration=out/"declaration";declaration.mkdir()
    write(declaration/"definition.json",definition)
    source=c.local_file(implementations.base(definition,c.ROOT),definition["specification_source"])
    dest=declaration/definition["specification_source"];dest.parent.mkdir(parents=True,exist_ok=True)
    if dest.exists():raise ValueError("Specification path collides with the archived declaration")
    shutil.copyfile(source,dest)
    for name,raw in support.items():
        target=out/name;target.parent.mkdir(exist_ok=True)
        with target.open("xb") as stream:stream.write(raw)
    write(out/"plan.json",plan)
    state={"format":"crucible-evaluation-outcomes-v1","plan_sha256":plan["sha256"],
           "started_utc":datetime.now(timezone.utc).isoformat(),"status":"running","outcomes":[]}
    write(out/"workflow.json",state)
    errors=(ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError)
    for row in rows:
        key=row["id"];folder=out/"runs"/key
        result={"configuration":key,"implementation_sha256":c.digest(snapshot),
                "orchestration":orchestration.record(),"native_phases":orchestration.record()}
        try:
            if c.digest(implementations.select(definition,snapshot["id"],configuration=key))!=c.digest(snapshot):
                raise ValueError("Implementation changed after the evaluation plan was fixed")
            _,now=dependencies([row],snapshot,paths[key])
            if now[key]!=dependency_ids[key]:raise ValueError("Dependency changed after planning")
            with orchestration.phase(result["orchestration"],"native_total"):
                benchmark.run(definition,row,folder,paths[key],implementation=snapshot["id"],profile=plan["profile"],
                    phase_timings=result["native_phases"],**SAMPLING)
            with orchestration.phase(result["orchestration"],"native_audit"):
                checked=audit_run(folder/"record.json",True)
            result["native"]={"status":checked["status"],"record":str((folder/"record.json").relative_to(out))}
            native_record=c.read(folder/"record.json")
            complete=all(native_record["summary"][key]["memory"][op+":rss"]["complete"] for op in ("keygen","encapsulate","decapsulate"))
            result["rss"]={"status":"measured" if complete else "incomplete"}
        except errors as error:
            result["native"]=_record_error(out,f"failures/{key}-native.json",error)
            result["rss"]={"status":"unavailable","reason":"Native collection did not complete"}
        for name,collector,auditor in (("stack",stack.collect,stack.audit),("massif",memory.collect,memory.audit)):
            if result["native"]["status"]=="failed":
                result[name]={"status":"unavailable","reason":"Native collection did not complete"}
            elif not probes[name]["enabled"]:
                result[name]={"status":"unavailable","reason":probes[name]["reason"]}
            else:
                target=folder/("memory" if name=="massif" else "stack8m")
                try:
                    options={"trials":probes[name]["trials"]}
                    if name=="massif":options["profile_id"]="linux-massif-worker-v2"
                    with orchestration.phase(result["orchestration"],name+"_collection"):
                        collector(folder/"package",folder/"build/build.json",target,**options)
                    receipt=target/("memory.json" if name=="massif" else "stack.json")
                    with orchestration.phase(result["orchestration"],name+"_audit_and_compress"):
                        checked=auditor(receipt)
                        if name=="massif":
                            for path in sorted(target.glob("*.massif")):compress(path)
                        compressed=compress(receipt)
                    result[name]={"status":"measured" if checked["measured"]==checked["attempts"] else "incomplete",
                                  "record":str(compressed.relative_to(out))}
                except errors as error:
                    result[name]=_record_error(out,f"failures/{key}-{name}.json",error)
        state["outcomes"].append(result)
        write(out/"workflow.json",state,exclusive=False)
        if progress is not None:progress(result)
    statuses=[x[field]["status"] for x in state["outcomes"] for field in ("native","rss","stack","massif")]
    state["status"]="incomplete" if any(x in ("failed","incomplete") for x in statuses) else "complete-with-unavailable" if "unavailable" in statuses else "complete"
    state["finished_utc"]=datetime.now(timezone.utc).isoformat()
    write(out/"workflow.json",state,exclusive=False)
    return reports(out)


def reports(out):
    """Build a fresh projection only after auditing every retained numeric record."""
    out=Path(out);plan=c.read(out/"plan.json");state=c.read(out/"workflow.json")
    if any((out/name).exists() for name in ("resources.json","dashboard.html","manifest.json")):
        raise ValueError("Report artifacts already exist; rebuild into a new directory")
    if plan["format"]!=FORMAT or plan["sha256"]!=c.digest({k:v for k,v in plan.items() if k!="sha256"}):
        raise ValueError("Evaluation plan identity mismatch")
    definition=c.read(out/"declaration/definition.json")
    if c.digest(definition)!=plan["definition_sha256"] or state["plan_sha256"]!=plan["sha256"]:
        raise ValueError("Evaluation declaration/outcome binding mismatch")
    support=set()
    for item in plan.get("supporting_evidence",[]):
        name=item["path"]
        if name!="support/"+c.slug(Path(name).name) or name in support:
            raise ValueError("Invalid supporting evidence path")
        path=c.local_file(out,name)
        if path.stat().st_size!=item["bytes"] or sha(path)!=item["sha256"]:
            raise ValueError("Supporting evidence differs from the evaluation plan")
        support.add(name)
    if {str(path.relative_to(out)) for path in (out/"support").rglob("*") if path.is_file()}!=support:
        raise ValueError("Unexpected or missing supporting evidence")
    expected=[x["id"] for x in plan["configurations"]]
    if [x["configuration"] for x in state["outcomes"]]!=expected or state["status"]=="running":
        raise ValueError("Evaluation stopped before its complete planned schedule; retain the partial directory and use a new output for a new run")
    for row in plan["configurations"]:
        if c.select(definition,parameters=row["parameters"])!=row:raise ValueError("Planned tuple differs from construction")
    snapshot=plan["implementation"];implementations.validate(snapshot,definition)
    expected_records=set()
    for outcome in state["outcomes"]:
        key=outcome["configuration"]
        if outcome["implementation_sha256"]!=c.digest(snapshot):raise ValueError("Outcome uses another implementation")
        record=outcome["native"]
        if record["status"]=="failed":
            failure=c.read(c.local_file(out,record["detail"]))
            if failure.get("status")!="failed":raise ValueError("Failed run lacks a failure record")
            if outcome["rss"]["status"]!="unavailable":raise ValueError("Failed native run cannot supply process RSS")
        else:
            name=f"runs/{key}/record.json"
            if record.get("record")!=name:raise ValueError("Outcome refers to another native run")
            check=audit_run(c.local_file(out,name))
            if check["configuration"]!=key or check["implementation"]["sha256"]!=c.digest(snapshot) or check["status"]!=record["status"]:
                raise ValueError("Outcome differs from audited native evidence")
            raw=c.read(out/name)
            receipt=json_from((out/name).parent/"receipt.json")
            if receipt["profile"]["id"]!=plan["profile"] or receipt["sampling"]!=plan["sampling"]:
                raise ValueError("Native run differs from the planned measurement profile")
            dependency=plan["dependencies"][key]
            expected_dependency=[dependency["record_sha256"]] if dependency["record_sha256"] else []
            if ([x["file_sha256"] for x in receipt["build"]["dependency_evidence"]]!=expected_dependency
                    or [x["sha256"] for x in receipt["build"]["libraries"]]!=[x["sha256"] for x in dependency["libraries"]]):
                raise ValueError("Measured dependencies differ from the evaluation plan")
            rss="measured" if all(raw["summary"][key]["memory"][op+":rss"]["complete"] for op in ("keygen","encapsulate","decapsulate")) else "incomplete"
            if outcome["rss"]["status"]!=rss:raise ValueError("RSS outcome differs from evidence")
            expected_records.add(name)
        for name,auditor in (("stack",stack.audit),("massif",memory.audit)):
            item=outcome[name]
            if item["status"] in ("measured","incomplete"):
                path=c.local_file(out,item["record"])
                expected_path=f"runs/{key}/"+("stack8m/stack.json.gz" if name=="stack" else "memory/memory.json.gz")
                if item["record"]!=expected_path:raise ValueError("Outcome refers to another instrument run")
                check=auditor(path)
                if json_from(path)["trials"]!=plan["instruments"][name]["trials"]:
                    raise ValueError("Instrument sampling differs from the evaluation plan")
                status="measured" if check["attempts"]==check["measured"] else "incomplete"
                if item["status"]!=status:raise ValueError("Instrument outcome differs from evidence")
            elif item["status"]=="failed":
                if c.read(c.local_file(out,item["detail"])).get("status")!="failed":raise ValueError("Missing instrument failure")
            elif item["status"]!="unavailable" or (record["status"]!="failed" and plan["instruments"][name]["enabled"]):
                raise ValueError("A planned instrument cannot silently become unavailable")
    actual_records={str(p.relative_to(out)) for p in (out/"runs").rglob("record.json")}
    if actual_records!=expected_records:raise ValueError("Unexpected or missing native evidence in evaluation")
    statuses=[x[field]["status"] for x in state["outcomes"] for field in ("native","rss","stack","massif")]
    expected_status="incomplete" if any(x in ("failed","incomplete") for x in statuses) else "complete-with-unavailable" if "unavailable" in statuses else "complete"
    if state["status"]!=expected_status:raise ValueError("Evaluation completeness differs from outcomes")
    selection={"definition":definition,"configurations":plan["configurations"],"route":plan["route"],
        "implementations":[snapshot],"default":snapshot["id"],"definition_path":"declaration/definition.json"}
    projection.build(out,selections=[selection],evidence_root=out,link_root=out,
        metadata={"link_mode":"relative","workflow":state})
    dashboard.render(out/"resources.json",out/"dashboard.html")
    files=[]
    for path in sorted(out.rglob("*")):
        parts=path.relative_to(out).parts
        build=parts[0]=="runs" and (len(parts)>2 and parts[2]=="build" or len(parts)>3 and parts[3]=="build")
        if not path.is_file() or build or path==out/"manifest.json":continue
        if path.is_symlink():raise ValueError("Evaluation archive cannot contain symlinks")
        files.append({"path":str(path.relative_to(out)),"sha256":sha(path),"bytes":path.stat().st_size})
    manifest={"format":"crucible-evaluation-bundle-v1","plan_sha256":plan["sha256"],"files":files,
        "producers":{str(p.relative_to(CODE_ROOT)):sha(p) for p in (Path(__file__),Path(projection.__file__),Path(dashboard.__file__),CODE_ROOT/"website/resource-dashboard.html")},
        "scope":"Local resource evidence; no independent execution attestation, security estimate or side-channel assessment. Build binaries are excluded from the portable inventory."}
    write(out/"manifest.json",manifest)
    return {"output":str(out),"dashboard":str(out/"dashboard.html"),"configurations":len(expected),"status":state["status"]}


def rebuild(source, output):
    """Verify a portable inventory, copy its evidence, and render without execution."""
    source=Path(source).resolve();manifest=c.read(source/"manifest.json")
    if manifest.get("format")=="crucible-protocol-evaluation-bundle-v1":
        from .protocol_workflow import rebuild as protocol_rebuild
        return protocol_rebuild(source,output)
    if manifest.get("format")!="crucible-evaluation-bundle-v1":raise ValueError("Unknown evaluation bundle")
    names=[]
    for item in manifest["files"]:
        name=item["path"];path=c.local_file(source,name)
        if name in names or path.stat().st_size!=item["bytes"] or sha(path)!=item["sha256"]:
            raise ValueError("Evaluation archive inventory mismatch")
        names.append(name)
    if not {"plan.json","workflow.json","declaration/definition.json","resources.json","dashboard.html"}.issubset(names):
        raise ValueError("Incomplete evaluation inventory")
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    for name in names:
        if name in ("resources.json","dashboard.html","COVERAGE.md"):continue
        target=out/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(c.local_file(source,name),target)
    return reports(out)
