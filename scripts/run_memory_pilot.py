#!/usr/bin/env python3
"""Run the same Linux memory instrument on five distinct published KEM families."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"evaluation")]
from crucible_schemes import catalogue as c
from crucible_schemes.materialize import prepare
from crucible_schemes.memory import collect
from kemkit import contract,native


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dependency",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);dep=c.read(a.dependency)
    if contract.file_hash(dep["library"])!=dep["library_sha256"]:raise SystemExit("Dependency changed")
    results=[]
    for scheme,release in (("ml-kem","fips203-oqs016-v1"),("frodokem","salted-oqs016-v1"),("hqc","20250822-oqs016-v1"),("sntrup","1"),("classic-mceliece","20221023-oqs016-v1")):
        d=c.construction(scheme,release);config=d["configurations"][0];root=a.output/scheme;root.mkdir()
        prepare(d,config,root/"package");package=contract.load(root/"package")
        native.build(package,root/"build",[dep["include"]],[dep["library"]],[a.dependency])
        result=collect(root/"package",root/"build/build.json",root/"memory",2)
        results.append({"scheme":scheme,"release":release,"configuration":config["id"],**result})
        print(json.dumps(results[-1]),flush=True)
    (a.output/"summary.json").write_text(json.dumps(results,indent=2,sort_keys=True)+"\n")
    if any(x["measured"]!=x["attempts"] for x in results):raise SystemExit("Some memory attempts failed; retained for inspection")


if __name__=="__main__":main()
