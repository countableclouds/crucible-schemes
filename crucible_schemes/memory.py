"""Coherent, explicitly scoped memory measurements and read-only auditing."""
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
from . import orchestration
import sys
from . import catalogue as c

FIELDS=("time","mem_heap_B","mem_heap_extra_B","mem_stacks_B")


def measurement_profile(name):
    if name not in ("linux-massif-worker-v1", "linux-massif-worker-v2"):
        raise ValueError("Unknown memory profile")
    return c.read(c.ROOT/"profiles"/(name+".json"))


def parse_massif(text):
    if len(text)>32_000_000:raise ValueError("Massif file exceeds inspection limit")
    snapshots=[];row=None;seen=set();unit=None
    def finish():
        if row is not None:
            if set(FIELDS)-row.keys():raise ValueError("Incomplete memory snapshot")
            snapshots.append(dict(row))
    for line in text.splitlines():
        if line.startswith("time_unit:"):
            if unit is not None:raise ValueError("Duplicate time unit")
            unit=line.split(":",1)[1].strip()
        elif line.startswith("snapshot="):
            finish();number=int(line.split("=",1)[1])
            if number<0 or number in seen or len(seen)>=10000:raise ValueError("Invalid snapshot identity")
            seen.add(number);row={"snapshot":number}
        elif any(line.startswith(key+"=") for key in FIELDS):
            key,value=line.split("=",1)
            if row is None or key in row:raise ValueError("Misplaced or duplicate memory field")
            n=int(value)
            if not 0<=n<2**63:raise ValueError("Invalid memory quantity")
            row[key]=n
    finish()
    if unit!="B" or not snapshots:raise ValueError("Wrong time unit or empty memory trace")
    if any(b["time"]<a["time"] for a,b in zip(snapshots,snapshots[1:])):raise ValueError("Nonmonotonic memory trace")
    maximum=max(snapshots,key=lambda x:sum(x[k] for k in FIELDS[1:]))
    return {"snapshot_count":len(snapshots),"observed_peak_bytes":sum(maximum[k] for k in FIELDS[1:]),
            "peak_snapshot":maximum,
            "component_observed_maxima":{k:max(x[k] for x in snapshots) for k in FIELDS[1:]}}


def collect(package_path,build_path,output,trials=2,profile_id="linux-massif-worker-v1"):
    if platform.system()!="Linux":raise ValueError("This memory profile requires Linux with Valgrind")
    if type(trials) is not int or not 1<=trials<=20:raise ValueError("Memory trials must be 1..20")
    tool=shutil.which("valgrind")
    if not tool:raise ValueError("Install Valgrind before selecting this profile")
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from .runners import kit_for_build
    build=c.read(build_path);contract,native,receipts=kit_for_build(build)
    package=contract.load(package_path);receipts.build_record(build,package["package_id"],True)
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    profile=measurement_profile(profile_id)
    def file_limit():
        import resource
        limit=profile["artifact_limit_bytes"]
        resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    rows=[]
    for config in package["configurations"]:
        for operation in contract.OPERATIONS:
            for trial in range(trials):
                state,payload=native.worker(build["binary"],package["root"],["fixture",config["id"],operation])
                row={"configuration":config["id"],"operation":operation,"trial":trial,"fixture_outcome":state,"status":"not-run"}
                if state["status"]=="complete":
                    name=f"{config['id']}-{operation}-{trial}.massif";path=out/name
                    command=[tool,*profile["options"],"--massif-out-file="+str(path),"--log-file=/dev/null",build["binary"],"rss",config["id"],operation]
                    row["orchestration"]=orchestration.record()
                    try:
                        with orchestration.phase(row["orchestration"],"massif_process"):
                            result=subprocess.run(command,input=payload,capture_output=True,cwd=package["root"],env=native.ENV,timeout=180,
                                preexec_fn=file_limit if "artifact_limit_bytes" in profile else None)
                        events,invalid=native.parse_output(result.stdout)
                        good=result.returncode==0 and not invalid and len(events)==1 and events[0]["status"]==0 and events[0]["lengths_valid"] and events[0]["agreement"] is not False
                        row.update({"status":"measured" if good else "error","exit_code":result.returncode,
                                    "numeric_outcome":events if not invalid else [],"command":command})
                        if path.is_file():
                            row.update({"artifact":name,"artifact_sha256":contract.file_hash(path),"artifact_bytes":path.stat().st_size})
                            try:row["summary"]=parse_massif(path.read_text())
                            except ValueError as error:row.update({"status":"error","inspection_error":str(error)})
                        else:row["status"]="error"
                    except subprocess.TimeoutExpired:row["status"]="timeout"
                    finally:del payload
                rows.append(row)
    receipts.build_record(build,package["package_id"],True)
    record={"format":"crucible-memory-run-v1","profile":profile,"profile_sha256":c.digest(profile),
            "package_id":package["package_id"],"build":build,"environment":native.host(),
            "instrument":{"version":subprocess.check_output([tool,"--version"],text=True).strip(),"launcher_sha256":contract.file_hash(tool)},
            "producer_sha256":contract.file_hash(__file__),"trials":trials,"configurations":[x["id"] for x in package["configurations"]],"attempts":rows}
    record["sha256"]=c.digest(record)
    with (out/"memory.json").open("x") as f:json.dump(record,f,indent=2,sort_keys=True);f.write("\n")
    return audit(out/"memory.json")


def audit(path):
    from .evidence import json_from
    path=Path(path);record=json_from(path)
    if record["format"]!="crucible-memory-run-v1":raise ValueError("Unsupported memory record")
    if c.digest({k:v for k,v in record.items() if k!="sha256"})!=record["sha256"]:raise ValueError("Memory payload hash mismatch")
    if c.digest(record["profile"])!=record["profile_sha256"] or record["profile"]!=measurement_profile(record["profile"]["id"]):raise ValueError("Memory profile mismatch")
    if type(record["trials"]) is not int or not 1<=record["trials"]<=20:raise ValueError("Invalid memory sampling plan")
    if not record["configurations"] or len(set(record["configurations"]))!=len(record["configurations"]):raise ValueError("Invalid memory configuration list")
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from .runners import kit_for_build
    _,native,receipts=kit_for_build(record["build"])
    receipts.build_record(record["build"],record["package_id"],False)
    expected=[(config,op,n) for config in record["configurations"] for op in ("keygen","encapsulate","decapsulate") for n in range(record["trials"])]
    actual=[(x["configuration"],x["operation"],x["trial"]) for x in record["attempts"]]
    if expected!=actual:raise ValueError("Incomplete or reordered memory attempt schedule")
    for row in record["attempts"]:
        if row["status"] not in ("measured","error","timeout","not-run"):raise ValueError("Unknown memory outcome")
        if row["status"]=="measured" and "artifact" not in row:raise ValueError("Measured memory needs raw evidence")
        if row["status"]=="measured":
            events=[native.numeric_event(x) for x in row.get("numeric_outcome",[])]
            if (row.get("exit_code")!=0 or row["fixture_outcome"]["status"]!="complete" or len(events)!=1
                    or events[0]["event"]!="memory" or events[0]["status"]!=0 or not events[0]["lengths_valid"]
                    or events[0]["agreement"] is False):raise ValueError("Successful memory measurement needs a successful native outcome")
            command=row["command"]
            if command[1:1+len(record["profile"]["options"])]!=record["profile"]["options"] or command[-4:]!=[record["build"]["binary"],"rss",row["configuration"],row["operation"]]:raise ValueError("Memory invocation differs from declared profile")
        if "artifact" in row:
            from .evidence import bytes_from
            name=row["artifact"] if (path.parent/row["artifact"]).exists() else row["artifact"]+".gz"
            file=c.local_file(path.parent,name);raw=bytes_from(file,128_000_000 if "inspection_error" in row else 32_000_000)
            if hashlib.sha256(raw).hexdigest()!=row["artifact_sha256"] or row.get("artifact_bytes",len(raw))!=len(raw):raise ValueError("Memory artifact identity mismatch")
            if "inspection_error" in row:
                if row["status"]!="error" or "summary" in row:raise ValueError("Unparsed memory cannot be a successful observation")
                try:parse_massif(raw.decode())
                except ValueError as error:
                    if str(error)!=row["inspection_error"]:raise ValueError("Memory inspection error differs")
                else:raise ValueError("A valid trace cannot be labeled unparsed")
            elif parse_massif(raw.decode())!=row["summary"]:raise ValueError("Memory artifact/summary mismatch")
    return {"attempts":len(actual),"measured":sum(x["status"]=="measured" for x in record["attempts"]),"verification":"Offline consistency check; not independent reproduction"}
