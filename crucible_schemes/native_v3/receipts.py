"""Structural and semantic checks for runner receipts; no trust in aggregates.

Hashes establish which bytes were recorded, not truthful execution by an author.
An independent rerun is still needed for independent measurement evidence.
"""
from __future__ import annotations
from datetime import datetime
import math
from pathlib import Path
from . import contract as c
from . import native as n


def require(condition,message):
    if not condition: raise ValueError(message)


def signed(record,label):
    require(record.get("sha256")==c.digest({k:v for k,v in record.items() if k!="sha256"}),label+" digest mismatch")


def outcome(o,allow_skip=False):
    c.exact_keys(o,{"status","wall_seconds","exit_code"},{"output_error"})
    require(o["status"] in (("complete","error","timeout","not-run") if allow_skip else ("complete","error","timeout")),"Unknown attempt status")
    require(type(o["wall_seconds"]) in (int,float) and math.isfinite(o["wall_seconds"]) and o["wall_seconds"]>=0,"Invalid elapsed time")
    require(o["exit_code"] is None or type(o["exit_code"]) is int,"Invalid exit code")
    if o["status"]=="complete": require(o["exit_code"]==0 and "output_error" not in o,"Successful worker has an error")
    if o["status"] in ("timeout","not-run"): require(o["exit_code"] is None,"Uncompleted worker has an exit code")
    if o["status"]=="not-run": require(o["wall_seconds"]==0,"Skipped worker has elapsed time")


def coverage(rows,fields,expected):
    observed=[tuple(r[f] for f in fields) for r in rows]
    require(len(observed)==len(set(observed)) and set(observed)==set(expected),"Missing or duplicated planned attempts")


def capacities(config,event,op=None):
    caps=[config["lengths"][f]["capacity"] for f in c.FIELDS]
    selection=range(4) if op is None else (0,1) if op=="keygen" else (0,2,3) if op=="encapsulate" else (1,2,3)
    verify=caps[3] if op in (None,"decapsulate") else 0
    require(event["driver_io_capacity_bytes"]==sum(caps[i] for i in selection),"Caller I/O capacity mismatch")
    require(event["verification_capacity_bytes"]==verify,"Verification buffer capacity mismatch")
    require(event["guard_bytes"]==32*(len(selection)+(op in (None,"decapsulate"))),"Guard allocation mismatch")


def agreement(event,op,baseline=False):
    expected=op=="decapsulate" and event["status"]==0 and event["lengths_valid"] and not baseline
    require(event["agreement_checked"]==expected,"Agreement check does not match operation/outcome")


def build_record(build,package_id,check_local=False):
    signed(build,"Build")
    require(build["format"]=="crucible-kem-build-draft-1" and build["package_id"]==package_id,"Build identity mismatch")
    require(build["kit_sources"]==n.source_inventory(),"Runner source identity differs; use the archived runner version")
    probe=build["probe_check"]
    require(probe["event"]=="probe-check" and n.integer(probe["stack_control_bytes"]) and n.integer(probe["stack_probe_bytes"]) and probe["stack_probe_bytes"]>=probe["stack_control_bytes"]+12000,"Stack instrument control failed")
    if check_local:
        require(c.file_hash(build["binary"])==build["binary_sha256"],"Local executable changed")
        for p,h in build["compiler_dependencies"].items(): require(c.file_hash(p)==h,"Compiler input changed: "+p)
        for item in build["libraries"]: require(c.file_hash(item["path"])==item["sha256"],"Linked library changed")


def validate(receipt,check_local=False):
    c.exact_keys(receipt,{"format","started_at","finished_at","package","profile","profile_sha256","build","environment","sampling","adapter_checks","timing_attempts","fixture_attempts","memory_attempts","sha256"})
    signed(receipt,"Run")
    require(receipt["format"]=="crucible-kem-run-draft-1","Unsupported run format")
    start=datetime.fromisoformat(receipt["started_at"]);end=datetime.fromisoformat(receipt["finished_at"])
    require(start.tzinfo is not None and end>=start,"Invalid measurement dates")
    package=c.embedded(receipt["package"])
    require(package["native_supported"] and all(x["runnable_lengths"] for x in package["configurations"]),"Unsupported execution scope")
    plan=receipt["sampling"];require(plan==n.sampling(**plan),"Invalid sampling plan")
    require(receipt["profile_sha256"]==c.file_hash(n.HERE/"profile.json") and receipt["profile"]==c.strict_json(n.HERE/"profile.json"),"Measurement profile mismatch")
    build_record(receipt["build"],package["package_id"],check_local)
    env=receipt["environment"]
    require(env["os"]==receipt["build"]["os"] and env["architecture"]==receipt["build"]["architecture"],"Build/run platform mismatch")
    require(env["threads"]==1 and env["clock"]=="CLOCK_MONOTONIC_RAW" and type(env["identified"]) is bool,"Unknown execution environment")
    require(env.get("rss_method")==n.rss_method(env["os"]),"RSS method differs from the platform profile")
    configs={x["id"]:x for x in package["configurations"]};ids=list(configs)
    coverage(receipt["adapter_checks"],("configuration",),((s,) for s in ids))
    for a in receipt["adapter_checks"]:
        c.exact_keys(a,{"configuration","outcome","result","trust"});outcome(a["outcome"])
        c.exact_keys(a["result"],{"event","status"})
        require(a["trust"]=="adapter-reported" and a["result"]["event"]=="adapter-check" and type(a["result"]["status"]) is int and a["result"]["status"] in range(5),"Unknown self-test result")
    coverage(receipt["timing_attempts"],("configuration","run"),((s,r) for s in ids for r in range(plan["workers"])))
    for a in receipt["timing_attempts"]:
        c.exact_keys(a,{"configuration","run","outcome","events"});outcome(a["outcome"])
        events=a["events"];config=configs[a["configuration"]]
        require(type(a["run"]) is int,"Invalid worker index")
        for e in events: n.numeric_event(e)
        if a["outcome"]["status"]=="complete": require(n.schedule(events,plan["warmups"],plan["trials"]),"Incomplete successful timing worker")
        if events:
            require(events[0]["event"]=="setup","Missing initialization event");capacities(config,events[0])
        if len(events)>1: require(events[1]["event"]=="clock","Missing clock calibration")
        expected=[(p,t,op) for p,count in (("first-call",1),("warmup",plan["warmups"]),("measured",plan["trials"])) for t in range(count) for op in c.OPERATIONS]
        previous=True
        for i,e in enumerate(events[2:]):
            require(i<len(expected) and e["event"]=="sample" and (e["phase"],e["trial"],e["operation"])==expected[i],"Timing prefix differs from plan")
            if i%3==0: previous=True
            require((e["status"]==5)==(not previous),"Dependent operation executed/skipped inconsistently")
            agreement(e,e["operation"])
            previous=e["status"]==0 and e["lengths_valid"] and e["agreement"] is not False
    coverage(receipt["fixture_attempts"],("configuration","operation","trial"),((s,op,t) for s in ids for op in c.OPERATIONS for t in range(plan["memory_trials"])))
    fixtures={}
    for a in receipt["fixture_attempts"]:
        c.exact_keys(a,{"configuration","operation","trial","outcome"});outcome(a["outcome"])
        require(type(a["trial"]) is int,"Invalid fixture index")
        fixtures[(a["configuration"],a["operation"],a["trial"])]=a
    coverage(receipt["memory_attempts"],("configuration","operation","trial","method"),((s,op,t,m) for s in ids for op in c.OPERATIONS for t in range(plan["memory_trials"]) for m in n.METHODS))
    for a in receipt["memory_attempts"]:
        c.exact_keys(a,{"configuration","operation","trial","method","outcome","events"});outcome(a["outcome"],True)
        require(type(a["trial"]) is int,"Invalid memory index")
        fixture=fixtures[(a["configuration"],a["operation"],a["trial"])];ready=fixture["outcome"]["status"]=="complete"
        require((a["outcome"]["status"]=="not-run")== (not ready),"Memory work differs from fixture outcome")
        if a["outcome"]["status"]=="complete": require(len(a["events"])==1,"Incomplete memory worker")
        for e in a["events"]:
            n.numeric_event(e);require(e["event"]=="memory" and e["status"]!=5,"Invalid memory event")
            capacities(configs[a["configuration"]],e,a["operation"])
            agreement(e,a["operation"],a["method"]=="rss-baseline")
            require(e["stack_watermark_bytes"]<1024*1024,"Stack probe saturated")
            if a["method"]!="stack": require(e["stack_watermark_bytes"]==0,"RSS contaminated by stack instrumentation")
    return n.summarize(receipt)
