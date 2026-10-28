"""A common native build/measurement protocol. No per-scheme benchmark code."""
from __future__ import annotations
from collections import Counter
from datetime import datetime,timezone
import json
import math
import os
from pathlib import Path
import platform
import shlex
import shutil
import statistics
import subprocess
import time
from . import contract as c

HERE=Path(__file__).resolve().parent
METHODS=("rss-baseline","rss","stack")
ENV={"PATH":"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","LANG":"C"}


def run_command(command,cwd,timeout=60):
    p=subprocess.run(list(map(str,command)),cwd=cwd,env={**ENV,"TMPDIR":str(cwd)},stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode: raise ValueError("Build command failed: "+p.stderr.decode(errors="replace")[-4000:])
    return p.stdout


def cstring(s): return '"'+''.join(f"\\x{b:02x}" for b in s.encode())+'"'


def config_header(package):
    lines=[]
    for i,config in enumerate(package["configurations"]):
        parameters=[]
        for name,value in sorted(config["parameters"].items()):
            kind=package["manifest"]["parameter_domain"][name]["type"]
            encoded=value if type(value) is str else str(value).lower()
            parameters.append("{"+",".join(map(cstring,(name,kind,encoded)))+"}")
        lines.append(f"static const ce_parameter parameters_{i}[]={{"+(",".join(parameters) if parameters else "{0}")+"};")
    lines.append("static const ce_config ce_configs[]={")
    for i,config in enumerate(package["configurations"]):
        caps=[str(config["lengths"][f]["capacity"] or 0) for f in c.FIELDS]
        lines.append("{"+cstring(config["id"])+f",parameters_{i},{len(config['parameters'])},"+"{"+",".join(caps)+"}},")
    lines.extend(["};",f"static const size_t ce_config_count={len(package['configurations'])};"])
    return "\n".join(lines)+"\n"


def source_inventory():
    return [{"path":p.name,"sha256":c.file_hash(p)} for p in sorted(HERE.glob("*.py"))]+[
        {"path":name,"sha256":c.file_hash(HERE/name)} for name in ("runner.c","ce_kem.h","rss.h","profile.json")]


def build(package,output,includes=(),libraries=(),dependency_evidence=()):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    if platform.system() not in ("Darwin","Linux"): raise ValueError("Native profile supports Darwin and Linux")
    root=package["root"]; imp=package["manifest"]["implementation"]
    includes=[Path(p).resolve(strict=True) for p in includes];libraries=[Path(p).resolve(strict=True) for p in libraries]
    if any(not p.is_dir() for p in includes) or any(p.suffix!=".a" or not p.is_file() for p in libraries): raise ValueError("Use include directories and explicit static .a libraries")
    compiler=run_command(["cc","--version"],output).decode().strip()
    sdk=run_command(["xcrun","--show-sdk-version"],output).decode().strip() if platform.system()=="Darwin" else None
    header=output/"config_table.h";header.write_text(config_header(package))
    sources=[HERE/"runner.c",c.local_file(root,imp["adapter"]),*[c.local_file(root,p) for p in imp["sources"] if p.endswith(".c")]]
    if len(set(sources))!=len(sources): raise ValueError("Duplicated compilation unit")
    objects=[];commands=[];dependencies={}
    for i,source in enumerate(sources):
        obj=output/f"source-{i}.o";dep=output/f"source-{i}.d"
        command=["cc","-std=c11","-O3","-Wall","-Wextra","-Werror","-pthread","-MMD","-MF",dep,"-MT","object",
                 *[v for path in (HERE,output,root,*includes) for v in ("-I",path)],"-c",source,"-o",obj]
        run_command(command,output);commands.append(list(map(str,command)));objects.append(obj)
        tokens=shlex.split(dep.read_text().replace("\\\n"," "))
        if not tokens or tokens[0]!="object:": raise ValueError("Unexpected compiler dependency list")
        for name in tokens[1:]:
            p=Path(name).resolve();dependencies[str(p)]=c.file_hash(p)
    binary=output/"kem-runner"
    link=["cc","-pthread",*objects,*libraries,"-o",binary]
    run_command(link,output);commands.append(list(map(str,link)))
    test=json.loads(run_command([binary,"probe-check"],output))
    if test.get("event")!="probe-check" or test["stack_probe_bytes"]<test["stack_control_bytes"]+12000: raise ValueError("Stack instrument control failed")
    linked=[{"path":str(p),"sha256":c.file_hash(p)} for p in libraries]
    supporting=[]
    for path in dependency_evidence:
        evidence=json.loads(Path(path).read_text())
        if evidence.get("library_sha256") not in {x["sha256"] for x in linked}: raise ValueError("Dependency evidence does not identify a linked library")
        supporting.append({"file_sha256":c.file_hash(path),"record":evidence,"verification":"Supplied provenance record matches linked library hash; not independent build attestation"})
    result={"format":"crucible-kem-build-draft-1","package_id":package["package_id"],"kit_sources":source_inventory(),
            "compiler":compiler,"sdk":sdk,"os":platform.system(),"architecture":platform.machine(),"commands":commands,
            "compiler_dependencies":dependencies,"libraries":linked,"dependency_evidence":supporting,
            "config_table_sha256":c.file_hash(header),"binary":str(binary),"binary_sha256":c.file_hash(binary),"probe_check":test}
    result["sha256"]=c.digest(result);(output/"build.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    return result


def rss_method(os_name):
    return {"Linux":"linux-proc-status-vmhwm-v1", "Darwin":"darwin-getrusage-maxrss-v1"}[os_name]


def host():
    result={"os":platform.system(),"os_release":platform.release(),"architecture":platform.machine(),"threads":1,
            "rss_method":rss_method(platform.system()),"clock":"CLOCK_MONOTONIC_RAW","cpu_affinity":"not pinned","frequency_control":"OS managed; not fixed",
            "background_load":"not isolated","hardware":{}}
    if platform.system()=="Darwin":
        p=subprocess.run(["/usr/sbin/sysctl","machdep.cpu.brand_string","hw.model","hw.memsize","hw.logicalcpu","hw.physicalcpu"],capture_output=True,text=True,env=ENV)
        for line in p.stdout.splitlines():
            if ": " in line:
                key,value=line.split(": ",1);result["hardware"][key]=value
        result["cpu"]=result["hardware"].get("machdep.cpu.brand_string","unavailable")
    elif platform.system()=="Linux":
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if ":" in line:
                key,value=map(str.strip,line.split(":",1))
                if key in ("model name","Hardware","vendor_id","cpu MHz") and key not in result["hardware"]: result["hardware"][key]=value
        result["cpu"]=result["hardware"].get("model name",result["hardware"].get("Hardware","unavailable"))
        result["memory"]=next((line for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemTotal:")),"unavailable")
    else: raise ValueError("Unsupported platform")
    if platform.system()=="Linux":
        result["cpu_affinity"] = sorted(os.sched_getaffinity(0))
        if result["cpu"] == "unavailable":
            identifiers = {}
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if ":" in line:
                    key,value=map(str.strip,line.split(":",1))
                    if key in ("CPU implementer", "CPU part", "CPU architecture"):
                        identifiers.setdefault(key,value)
            if identifiers:
                result["hardware"].update(identifiers)
                result["cpu"] = "; ".join(k+"="+v for k,v in sorted(identifiers.items()))
        detector = shutil.which("systemd-detect-virt")
        result["virtualization"] = subprocess.run([detector], capture_output=True, text=True).stdout.strip() if detector else "unavailable"
    result["identified"]=result["cpu"]!="unavailable"
    return result


def worker(binary,root,args,payload=None):
    start=time.monotonic();raw=b"";code=None
    try:
        p=subprocess.run([binary,*args],input=payload,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,cwd=root,env=ENV,timeout=300)
        raw=p.stdout;code=p.returncode;status="complete" if code==0 else "error"
    except subprocess.TimeoutExpired as e: raw=e.stdout or b"";status="timeout"
    return {"status":status,"wall_seconds":time.monotonic()-start,"exit_code":code},raw


def integer(v): return type(v) is int and 0<=v<=2**63-1


def numeric_event(e):
    """Only these numeric shapes may leave a worker in a saved receipt.
    Discard malformed stdout rather than accidentally retaining secret logs."""
    if not isinstance(e,dict): raise ValueError("Non-object worker event")
    kind=e.get("event")
    if kind=="setup":
        c.exact_keys(e,{"event","duration_ns","driver_io_capacity_bytes","verification_capacity_bytes","guard_bytes"})
        if not all(integer(v) for k,v in e.items() if k!="event"): raise ValueError("Invalid setup numbers")
    elif kind=="clock":
        c.exact_keys(e,{"event","resolution_ns","minimum_positive_pair_ns"})
        if not all(integer(v) and 0<v<1_000_000_000 for k,v in e.items() if k!="event"): raise ValueError("Invalid clock calibration")
    elif kind in ("sample","memory"):
        keys={"event","status","lengths_valid","agreement_checked","agreement","lengths"}
        keys|={"phase","trial","operation","duration_ns"} if kind=="sample" else {"process_peak_rss_bytes","stack_watermark_bytes","driver_io_capacity_bytes","verification_capacity_bytes","guard_bytes"}
        c.exact_keys(e,keys)
        if type(e["status"]) is not int or e["status"] not in range(6) or type(e["lengths_valid"]) is not bool or type(e["agreement_checked"]) is not bool: raise ValueError("Invalid outcome type")
        if (e["agreement_checked"] and type(e["agreement"]) is not bool) or (not e["agreement_checked"] and e["agreement"] is not None): raise ValueError("Invalid agreement scope")
        c.exact_keys(e["lengths"],set(c.FIELDS))
        if not all(integer(v) for v in e["lengths"].values()): raise ValueError("Invalid byte length")
        if kind=="sample":
            if e["phase"] not in ("first-call","warmup","measured") or not integer(e["trial"]) or e["operation"] not in c.OPERATIONS: raise ValueError("Unknown timing position")
            if (e["status"]==5 and e["duration_ns"] is not None) or (e["status"]!=5 and not integer(e["duration_ns"])): raise ValueError("Missing attempt duration")
        elif not all(integer(e[k]) for k in keys if k.endswith("_bytes")) or e["process_peak_rss_bytes"]==0: raise ValueError("Invalid memory value")
    else: raise ValueError("Unknown worker event")
    return e


def parse_output(raw):
    result=[];invalid=False
    for line in raw.splitlines():
        try: result.append(numeric_event(c.json_data(line)))
        except (ValueError,TypeError,KeyError): invalid=True
    return result,invalid


def schedule(events,warmups,trials):
    if len(events)!=2+3*(1+warmups+trials) or events[0]["event"]!="setup" or events[1]["event"]!="clock": return False
    expected=[(p,t,op) for p,n in (("first-call",1),("warmup",warmups),("measured",trials)) for t in range(n) for op in c.OPERATIONS]
    return [(e.get("phase"),e.get("trial"),e.get("operation")) for e in events[2:]]==expected


def sampling(workers=5,warmups=3,trials=20,memory_trials=5):
    values=(workers,warmups,trials,memory_trials)
    if any(type(v) is not int for v in values) or not (2<=workers<=10 and 0<=warmups<=1000 and 2<=trials<=1000 and 2<=memory_trials<=20): raise ValueError("Sampling plan out of bounds")
    return dict(zip(("workers","warmups","trials","memory_trials"),values))


def collect(package,build_record,plan):
    from .receipts import build_record as validate_build
    validate_build(build_record,package["package_id"],True)
    if build_record["package_id"]!=package["package_id"] or build_record["kit_sources"]!=source_inventory(): raise ValueError("Package or runner changed since build")
    binary=build_record["binary"]
    if c.file_hash(binary)!=build_record["binary_sha256"]: raise ValueError("Measurement binary changed")
    if not package["native_supported"] or not all(x["runnable_lengths"] for x in package["configurations"]): raise ValueError("Complete encoding capacities and a supported setup profile before running; static validation/reporting remain available")
    started=datetime.now(timezone.utc).isoformat();environment=host();attempts=[];memory=[];fixtures=[];checks=[]
    for config in package["configurations"]:
        outcome,raw=worker(binary,package["root"],["adapter-check",config["id"]])
        try:
            e=json.loads(raw);c.exact_keys(e,{"event","status"})
            if e["event"]!="adapter-check" or type(e["status"]) is not int or e["status"] not in range(5): raise ValueError("Invalid check")
        except (ValueError,TypeError): e={"event":"adapter-check","status":4};outcome["status"]="error"
        checks.append({"configuration":config["id"],"outcome":outcome,"result":e,"trust":"adapter-reported"})
    for run in range(plan["workers"]):
        for config in package["configurations"]:
            outcome,raw=worker(binary,package["root"],["timing",config["id"],str(plan["warmups"]),str(plan["trials"])])
            events,invalid=parse_output(raw)
            if invalid or not schedule(events,plan["warmups"],plan["trials"]):
                if outcome["status"]=="complete": outcome["status"]="error"
                outcome["output_error"]="Invalid or incomplete numeric event stream; unrecognized output not retained"
            attempts.append({"configuration":config["id"],"run":run,"outcome":outcome,"events":events})
    for config in package["configurations"]:
        for op in c.OPERATIONS:
            for trial in range(plan["memory_trials"]):
                outcome,payload=worker(binary,package["root"],["fixture",config["id"],op])
                fixtures.append({"configuration":config["id"],"operation":op,"trial":trial,"outcome":outcome})
                for method in METHODS:
                    if outcome["status"]=="complete": state,raw=worker(binary,package["root"],[method,config["id"],op],payload)
                    else: state,raw={"status":"not-run","wall_seconds":0.0,"exit_code":None},b""
                    events,invalid=parse_output(raw)
                    if invalid or len(events)!=1 or events[0].get("event")!="memory":
                        if state["status"]=="complete": state["status"]="error"
                    memory.append({"configuration":config["id"],"operation":op,"trial":trial,"method":method,"outcome":state,"events":events})
                del payload
    if c.file_hash(binary)!=build_record["binary_sha256"]: raise ValueError("Measurement binary changed during collection")
    package_data={k:v for k,v in package.items() if k!="root"}
    receipt={"format":"crucible-kem-run-draft-1","started_at":started,"finished_at":datetime.now(timezone.utc).isoformat(),
             "package":package_data,"profile":json.loads((HERE/"profile.json").read_text()),"profile_sha256":c.file_hash(HERE/"profile.json"),
             "build":build_record,"environment":environment,"sampling":plan,"adapter_checks":checks,
             "timing_attempts":attempts,"fixture_attempts":fixtures,"memory_attempts":memory}
    receipt["sha256"]=c.digest(receipt);return receipt


def stats(values):
    if len(values)<2: raise ValueError("At least two observations required")
    q1,_,q3=statistics.quantiles(values,n=4,method="inclusive")
    return {"n":len(values),"mean":statistics.fmean(values),"median":statistics.median(values),"q1":q1,"q3":q3,"min":min(values),"max":max(values)}


def summarize(receipt):
    result={};plan=receipt["sampling"]
    for config in receipt["package"]["configurations"]:
        attempts=[a for a in receipt["timing_attempts"] if a["configuration"]==config["id"]]
        all_complete=all(a["outcome"]["status"]=="complete" for a in attempts)
        rows=[e for a in attempts for e in a["events"] if e.get("phase")=="measured"]
        costs={};lengths={}
        for op in c.OPERATIONS:
            events=[e for e in rows if e["operation"]==op]
            all_events=[e for a in attempts for e in a["events"] if e.get("operation")==op]
            good=all(e["status"]==0 and e["lengths_valid"] and (op!="decapsulate" or e["agreement"] is True) for e in all_events)
            covered=("public_key","private_key") if op=="keygen" else ("ciphertext","shared_secret") if op=="encapsulate" else ("shared_secret",)
            bounds_ok=all(c.check_length(config["lengths"][name],e["lengths"][name]) for e in all_events if e["status"]==0 for name in covered)
            complete=all_complete and good and bounds_ok and len(events)==plan["workers"]*plan["trials"]
            costs[op]={"complete":complete,"planned":plan["workers"]*plan["trials"],"recorded":len(events),"statuses":dict(Counter(str(e["status"]) for e in events)),
                       "encoding_checks_passed":bounds_ok,"agreement_failures":sum(e["agreement"] is False for e in events),
                       "duration_ns":stats([e["duration_ns"] for e in events]) if complete else None}
            costs[op]["all_phase_statuses"]=dict(Counter(str(e["status"]) for e in all_events))
            costs[op]["worker_medians_ns"]=[statistics.median([e["duration_ns"] for e in a["events"] if e.get("phase")=="measured" and e["operation"]==op]) for a in attempts] if complete else []
            if complete and op!="decapsulate":
                for name in covered: lengths[name]=stats([e["lengths"][name] for e in events])
        # Pair key and ciphertext from the SAME measured trial before summarizing.
        if costs["keygen"]["complete"] and costs["encapsulate"]["complete"]:
            sums=[]
            for a in attempts:
                trial_rows=[e for e in a["events"] if e.get("phase")=="measured"]
                for trial in range(plan["trials"]):
                    k=next(e for e in trial_rows if e["trial"]==trial and e["operation"]=="keygen")
                    enc=next(e for e in trial_rows if e["trial"]==trial and e["operation"]=="encapsulate")
                    sums.append(k["lengths"]["public_key"]+enc["lengths"]["ciphertext"])
            lengths["fresh_exchange"]=stats(sums)
        mem={}
        for op in c.OPERATIONS:
            for method in METHODS:
                attempts_m=[a for a in receipt["memory_attempts"] if (a["configuration"],a["operation"],a["method"])==(config["id"],op,method)]
                complete=len(attempts_m)==plan["memory_trials"] and all(a["outcome"]["status"]=="complete" and len(a["events"])==1 and a["events"][0]["status"]==0 and a["events"][0]["lengths_valid"] and a["events"][0]["agreement"] is not False for a in attempts_m)
                present=("public_key",) if op=="encapsulate" else ("private_key","ciphertext") if op=="decapsulate" else ()
                outputs=("public_key","private_key") if op=="keygen" else ("ciphertext","shared_secret") if op=="encapsulate" else ("shared_secret",)
                covered=set(present)|set(outputs if method!="rss-baseline" else ())
                complete=complete and all(c.check_length(config["lengths"][name],e["lengths"][name]) for a in attempts_m for e in a["events"] for name in covered)
                field="stack_watermark_bytes" if method=="stack" else "process_peak_rss_bytes"
                mem[op+":"+method]={"complete":complete,"values":stats([a["events"][0][field] for a in attempts_m]) if complete else None}
        result[config["id"]]={"computation":costs,"lengths":lengths,"memory":mem}
    return result
