#!/usr/bin/env python3
"""Run the pinned upstream single KAT for each enabled catalogue algorithm."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("dependency",type=Path);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();r=json.loads((a.dependency/"artifact.json").read_text())
    if sha(r["library"])!=r["library_sha256"]:raise SystemExit("Library changed")
    source=a.dependency/"source"/("liboqs-"+r["source_commit"])
    table=source/"tests/KATs/kem/kats.json"; expected=json.loads(table.read_text())
    binary=a.dependency/"build/tests/kat_kem"
    names=["ML-KEM-512","ML-KEM-768","ML-KEM-1024","FrodoKEM-640-SHAKE","FrodoKEM-976-SHAKE","FrodoKEM-1344-SHAKE",
           "HQC-1","HQC-3","HQC-5","sntrup761","Classic-McEliece-348864","Classic-McEliece-460896",
           "Classic-McEliece-6688128","Classic-McEliece-6960119","Classic-McEliece-8192128"]
    outcomes=[]
    for name in names:
        try:
            run=subprocess.run([str(binary),name],capture_output=True,timeout=60)
            actual=hashlib.sha256(run.stdout.replace(b"\r\n",b"\n")).hexdigest()
            row={"algorithm":name,"status":"passed" if run.returncode==0 and actual==expected[name]["single"] else "failed",
                 "expected_sha256":expected[name]["single"],"actual_sha256":actual,"exit_code":run.returncode}
        except subprocess.TimeoutExpired: row={"algorithm":name,"status":"timeout"}
        outcomes.append(row);print(name,row["status"],flush=True)
    out={"format":"crucible-library-kat-v1","library_sha256":r["library_sha256"],"binary_sha256":sha(binary),
         "expected_table_sha256":sha(table),"outcomes":outcomes,
         "scope":"Pinned upstream single KAT per algorithm, not an independent audit of the adapter or a mathematical correctness proof"}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("x") as f:json.dump(out,f,indent=2,sort_keys=True);f.write("\n")
    if any(x["status"]!="passed" for x in outcomes):raise SystemExit(1)


if __name__=="__main__":main()
