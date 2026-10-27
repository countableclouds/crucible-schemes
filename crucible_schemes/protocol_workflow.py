"""One-command collection for the preserved explicit-flow byte interface.

The process-per-call profile stays separate from steady-state KEM measurements.
Setup and variable-length transfers use the protocol kit's existing accounting.
"""
from pathlib import Path
import shutil
import subprocess
import sys

from . import catalogue as c
from .evidence import json_from, compress
from .workflow import sha, write


def modules():
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from protocolkit import model,native,trace,report
    return model,native,trace,report


def evaluate(package_path, output, includes=(), libraries=(), dependency_evidence=(), *, trials=30):
    model,native,trace,report=modules()
    package=model.load(package_path);report.validate_profile(package)
    if type(trials) is not int or not 2<=trials<=1000:raise ValueError("Use 2..1000 complete-flow trials")
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    archive=out/"package";archive.mkdir()
    files={x["path"] for x in package["base"]["inventory"]+package["inventory"]}
    for name in sorted(files):
        destination=archive/name;destination.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(c.local_file(package["root"],name),destination)
    copied=model.load(archive)
    if copied["protocol_id"]!=package["protocol_id"]:raise ValueError("Protocol changed during archival")
    plan={"format":"crucible-protocol-evaluation-plan-v1","protocol_id":package["protocol_id"],
          "trials":trials,"producer_sha256":sha(__file__),"profile":"serialized-process-per-call-v1",
          "memory":"Per-operation process high-water RSS. Separate stack and tracked heap instruments are unavailable for this explicit-flow runner.",
          "side_channels":"Side-channel resistance is outside this evaluation baseline."}
    write(out/"plan.json",plan)
    status="incomplete"
    try:
        build=native.build(copied,out/"build",includes,libraries,dependency_evidence)
        receipt=trace.collect(copied,build,trials)
        write(out/"receipt.json",receipt)
        summary=trace.validate(receipt,True)
        status="complete" if all(row["complete"] for group in summary.values() for row in group.values()) else "incomplete"
        compress(out/"receipt.json")
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as error:
        write(out/"failure.json",{"status":"failed","error_type":type(error).__name__,"message":str(error)[:8000]})
    write(out/"workflow.json",{"status":status,"protocol_id":package["protocol_id"],"trials":trials})
    return reports(out)


def reports(out):
    model,native,trace,report=modules()
    out=Path(out);package=model.load(out/"package");plan=c.read(out/"plan.json")
    state=c.read(out/"workflow.json")
    if plan["protocol_id"]!=package["protocol_id"] or state["protocol_id"]!=package["protocol_id"]:
        raise ValueError("Protocol evaluation identity mismatch")
    path=out/"receipt.json.gz";receipt=json_from(path) if path.exists() else None
    if receipt is not None:
        summary=trace.validate(receipt)
        if receipt["package"]["protocol_id"]!=package["protocol_id"] or receipt["trials"]!=plan["trials"]:
            raise ValueError("Protocol receipt differs from evaluation plan")
        expected="complete" if all(row["complete"] for group in summary.values() for row in group.values()) else "incomplete"
    else:
        if not (out/"failure.json").is_file():raise ValueError("Protocol evaluation has neither a receipt nor a recorded failure")
        expected="incomplete"
    if state["status"]!=expected:raise ValueError("Protocol evaluation status differs from evidence")
    report.create(package,receipt,out/"graphs")
    data=c.read(out/"graphs/observations.json",limit=128_000_000)
    for scheme in data["schemes"]:
        available={r["metric"] for r in scheme["observations"] if r["status"]=="available"}
        measured=[op for op in scheme["operations"] if op in available]
        if measured:
            scheme["default_computation"]="first.encapsulate" if "first.encapsulate" in measured else measured[0]
            if any(key.startswith("process_rss_") for key in available):scheme["default_memory"]="process_rss"
    report.validate_projection(data)
    write(out/"graphs/observations.json",data,exclusive=False)
    # Choose measured first-call views on this standalone flow report; the
    # archived renderer and its warm-vs-first-call semantics remain unchanged.
    html=report.legacy.render(data).replace("computation:'encapsulate'","computation:data.schemes[0].default_computation||'encapsulate'",1)
    (out/"graphs/evaluation-preview.html").write_text(html)
    # The preserved renderer stays unchanged. The wrapper makes its narrower
    # measurement scope prominent in this workflow's standalone entry point.
    notice='<p style="margin:20px;padding:16px;border:1px solid #aaa">Explicit protocol flow evaluation: '+expected+'. This profile measures first calls and process RSS, including declared setup and variable-length transfers. Warm KEM throughput, separate stack and tracked heap measurements require the registered KEM workflow. Side-channel resistance is outside this evaluation baseline.</p>'
    (out/"dashboard.html").write_text('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Crucible · Protocol resources</title><style>body{margin:20px;font-family:system-ui,sans-serif;background:#f6f5ef}</style></head><body>'+notice+html+'</body></html>')
    files=[{"path":str(p.relative_to(out)),"sha256":sha(p),"bytes":p.stat().st_size}
           for p in sorted(out.rglob("*")) if p.is_file() and p.relative_to(out).parts[0]!="build" and p!=out/"manifest.json"]
    write(out/"manifest.json",{"format":"crucible-protocol-evaluation-bundle-v1","protocol_id":package["protocol_id"],"files":files,
        "producer_sha256":sha(__file__),"scope":"Audited numeric protocol traces; source and compiler identities retained. Not independent reproduction."})
    return {"output":str(out),"dashboard":str(out/"dashboard.html"),"configurations":len(package["configurations"]),
            "flows":len(package["flows"]),"status":expected}


def rebuild(source,output):
    source=Path(source).resolve();manifest=c.read(source/"manifest.json")
    if manifest.get("format")!="crucible-protocol-evaluation-bundle-v1":raise ValueError("Unknown protocol evaluation bundle")
    names=[]
    for item in manifest["files"]:
        path=c.local_file(source,item["path"])
        if item["path"] in names or sha(path)!=item["sha256"] or path.stat().st_size!=item["bytes"]:
            raise ValueError("Protocol evaluation inventory mismatch")
        names.append(item["path"])
    if not {"plan.json","workflow.json","package/protocol.json","package/scheme.json","dashboard.html"}.issubset(names):
        raise ValueError("Incomplete protocol evaluation inventory")
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    for name in names:
        if name=="dashboard.html" or name.startswith("graphs/"):continue
        target=out/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(c.local_file(source,name),target)
    return reports(out)
