#!/usr/bin/env python3
"""Trusted dispatch helper for the repository's pinned dependency recipes.

New schemes use the generic CLI with their own local build artifact; this helper
only downloads the three explicitly pinned, known dependency source archives.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from crucible_schemes import catalogue as c,implementations,workflow,orchestration,shared_dependencies


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scheme",default=os.environ.get("SCHEME","teaching-dh-kem"))
    parser.add_argument("--release",default=os.environ.get("RELEASE","7"))
    parser.add_argument("--implementation",default=os.environ.get("IMPLEMENTATION") or None)
    parser.add_argument("--configurations",default=os.environ.get("CONFIGURATIONS","dh-v7-tier-1"))
    parser.add_argument("--output",type=Path,default=ROOT/".local/resource-evaluation")
    parser.add_argument("--shared-dependencies",type=Path,default=os.environ.get("SHARED_DEPENDENCIES") or None,
        help="Run-scoped archives; never fall back to rebuilding on a failed handoff")
    args=parser.parse_args()
    definition=c.construction(args.scheme,args.release)
    selected=[x.strip() for x in args.configurations.split(",") if x.strip()]
    rows,_=workflow.choose(definition,selected or None)
    snapshot=implementations.select(definition,args.implementation)
    kind=snapshot["backend"]["kind"]
    # The same scheme has both a standard liboqs release and a research-native
    # release. Only the selected native implementation uses the NTRU recipe.
    native_sntrup=definition["scheme"]=="sntrup" and kind=="native"
    cache=ROOT/".local/dispatch-dependencies";cache.mkdir(parents=True,exist_ok=False)
    timings=orchestration.record()
    timing_path=cache/"preparation-timings.json"
    def save_timings():
        # Keep a failed build/check as the primary error even if storage also
        # fails while trying to retain its timing metadata.
        primary=sys.exception()
        try:workflow.write(timing_path,timings,exclusive=False)
        except OSError:
            if primary is None:raise
            print("Could not save preparation timing metadata after the original failure.",file=sys.stderr)
    def run(script,*arguments):
        try:
            with orchestration.phase(timings,script):
                subprocess.run([sys.executable,str(ROOT/"scripts"/script),*map(str,arguments)],check=True)
        finally:
            save_timings()
    def download(name,url):
        archive=cache/(name+".tar.gz")
        try:
            with orchestration.phase(timings,"download_"+name):
                with urllib.request.urlopen(url,timeout=120) as response,archive.open("xb") as stream:
                    import shutil
                    shutil.copyfileobj(response,stream)
        finally:
            save_timings()
        return archive
    dependencies={};openssl=None;oqs=None;supporting_evidence={}
    restored=None
    required=shared_dependencies.required(definition["scheme"],kind)
    if args.shared_dependencies and required:
        try:
            with orchestration.phase(timings,"shared_dependency_environment"):
                source=shared_dependencies.identity()
                abi=shared_dependencies.compatibility()
            with orchestration.phase(timings,"restore_"+required):
                restored,manifest=shared_dependencies.restore(args.shared_dependencies/(required+".tar.gz"),
                    os.environ.get("SHARED_"+required.upper()+"_SHA256"),required,source,
                    abi,shared_dependencies.destination(source))
                receipt=cache/"shared-dependency.json"
                workflow.write(receipt,{"format":"crucible-shared-dependency-consumption-v1",
                    "archive_sha256":os.environ["SHARED_"+required.upper()+"_SHA256"],"manifest":manifest,
                    "consumer_job":os.environ.get("GITHUB_JOB"),"scheme":args.scheme,"release":args.release,
                    "scope":"Dependency preparation reused within this run/attempt. KATs, measurements and derived libraries are fresh."})
                supporting_evidence[receipt.name]=receipt
        finally:save_timings()
    if kind in ("dhkem-x25519","ec-research","module-research","rsa-research","dh-research") or native_sntrup:
        if restored:openssl=restored/"artifact.json"
        else:
            archive=download("openssl","https://github.com/openssl/openssl/releases/download/openssl-3.6.3/openssl-3.6.3.tar.gz")
            run("build_openssl.py","--archive",archive,"--output",cache/"openssl")
            openssl=cache/"openssl/artifact.json"
    if kind in ("oqs","frodo-research","code-research"):
        if not restored:
            archive=download("liboqs","https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/5a1a854b0dc9f2141bdc771c555ee60c37950183")
            run("build_liboqs.py","--archive",archive,"--output",cache/"oqs")
        oqs_root=restored or cache/"oqs"
        run("check_liboqs.py",oqs_root,"--output",cache/"library-kats.json")
        supporting_evidence["library-kats.json"]=cache/"library-kats.json"
        oqs=oqs_root/"artifact.json"
    if native_sntrup:
        archive=download("ntruprime","https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz")
        run("build_sntrup_research.py","--archive",archive,"--dependency",openssl,"--output",cache/"sntrup")
        shared=cache/"sntrup/artifact.json"
    else:shared=oqs if kind=="oqs" else openssl
    for row in rows:
        dependency=shared
        if kind in ("frodo-research","code-research"):
            output=cache/row["id"]
            script="build_frodo_research.py" if kind=="frodo-research" else "build_code_research.py"
            prefix=[] if kind=="frodo-research" else [definition["scheme"]]
            run(script,*prefix,"--configuration",row["id"],"--dependency",oqs,"--output",output)
            dependency=output/"artifact.json"
        dependencies[row["id"]]=str(dependency) if dependency else None
    mapping=cache/"selected-dependencies.json";workflow.write(mapping,dependencies)
    workflow.write(timing_path,timings,exclusive=False)
    supporting_evidence["preparation-timings.json"]=timing_path
    result=workflow.evaluate(args.scheme,args.output,release=args.release,implementation=snapshot["id"],
        configurations=selected or None,dependency_map=mapping,memory_mode="full",
        supporting_evidence=supporting_evidence,
        progress=lambda row:print(json.dumps(row,sort_keys=True),flush=True))
    print(json.dumps(result,sort_keys=True))
    if result["status"]=="incomplete":raise SystemExit(2)


if __name__=="__main__":main()
