#!/usr/bin/env python3
"""Deliberate local integration check using reviewed DH and ML-KEM implementations.

Produces new observations. It neither downloads dependencies nor publishes them.
The repeat checks deliberately prohibit native execution to verify actual reuse.
"""
import argparse
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from crucible_schemes import catalogue as c, reference as r, workflow


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("profile","store","openssl","liboqs","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=False)
    summary={"format":"crucible-reference-workflow-check-v1","profile":c.read(args.profile),"checks":[],
        "scope":"Local integration/timing observations; not an independent execution attestation or production publication."}
    def run(label,scheme,release,configs,dep,mode,reuse=False):
        start=time.monotonic_ns()
        kwargs=dict(store=args.store,profile_path=args.profile,release=release,configurations=configs,
                    dependency=dep,memory_mode=mode)
        if reuse:
            with patch.object(workflow.benchmark,"run",side_effect=AssertionError("Repeat unexpectedly executed scheme code")):
                result=r.evaluate(scheme,args.output/label,**kwargs)
        else:result=r.evaluate(scheme,args.output/label,**kwargs)
        elapsed=time.monotonic_ns()-start
        batch=c.read(args.output/label/"batch.json")
        phases={}
        for entry in batch["entries"]:
            if entry["reused"]:continue
            state=c.read(args.output/label/entry["bundle"]/"workflow.json")
            for outcome in state["outcomes"]:
                for group in ("orchestration","native_phases"):
                    for phase in outcome[group]["phases"]:
                        key=group+"/"+phase["phase"]
                        phases[key]=phases.get(key,0)+phase["elapsed_ns"]
        summary["checks"].append({"label":label,"wall_ns":elapsed,"phase_elapsed_ns":phases,
            "result":result,"inventory_sha256":r.sha(args.output/label/"inventory.json")})
        r.write(args.output/"summary.json",summary)
        print(json.dumps({"label":label,"seconds":elapsed/1e9,"measured":result["measured"],"reused":result["reused"]}),flush=True)
        if result["status"]!="complete":raise RuntimeError("Reference check incomplete; inspect retained evidence")
        return result
    dh=c.construction("teaching-dh-kem","7")
    rows,_=workflow.choose(dh)
    selected=[rows[i]["id"] for i in (0,len(rows)//2,len(rows)-1)]
    first=run("dh-first","teaching-dh-kem","7",selected,args.openssl,"rss")
    repeated=run("dh-repeat","teaching-dh-kem","7",selected,args.openssl,"rss",True)
    if (first["measured"],repeated["reused"])!=(3,3):raise RuntimeError("Use a fresh store for this integration check")
    expanded=run("dh-one-more","teaching-dh-kem","7",selected+[rows[1]["id"]],args.openssl,"rss")
    if (expanded["measured"],expanded["reused"])!=(1,3):raise RuntimeError("Incremental collection mismatch")
    ml=c.construction("ml-kem","fips203-oqs016-v1");config=ml["configurations"][0]["id"]
    run("ml-full-first","ml-kem",ml["release"],[config],args.liboqs,"full")
    repeat=run("ml-full-repeat","ml-kem",ml["release"],[config],args.liboqs,"full",True)
    if repeat["reused"]!=1:raise RuntimeError("Full instrument reuse mismatch")
    start=time.monotonic_ns()
    with patch.object(r,"capture",side_effect=AssertionError("Read-only report inspected machine")), \
         patch.object(workflow.benchmark,"run",side_effect=AssertionError("Read-only report ran scheme code")):
        rebuilt=r.rebuild(args.output/"dh-one-more",args.output/"dh-rendered")
    elapsed=time.monotonic_ns()-start
    for name in ("resources.json","dashboard.html"):
        if (args.output/"dh-one-more"/name).read_bytes()!=(args.output/"dh-rendered"/name).read_bytes():
            raise RuntimeError("Read-only report changed frozen evidence")
    summary["checks"].append({"label":"read-only-render","wall_ns":elapsed,"result":rebuilt})
    summary["status"]="passed";r.write(args.output/"summary.json",summary)
    print(json.dumps({"status":"passed","summary":str(args.output/"summary.json"),"report_seconds":elapsed/1e9}),flush=True)


if __name__=="__main__":main()
