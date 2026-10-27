#!/usr/bin/env python3
"""Defensive local reproduction of the bounded public-input HQC research example.

This is a trusted-code demonstration, not isolation for adversarial submissions.
No real user keys or third-party systems are involved.
"""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT),str(ROOT/"evaluation")]
from crucible_schemes import catalogue as c
from crucible_schemes.materialize import prepare
from kemkit import contract,native

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dependency",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    d=c.construction("hqc");config=d["configurations"][0];dep=c.read(a.dependency)
    if dep["configuration"]!=config["id"] or sha(dep["library"])!=dep["library_sha256"]:raise ValueError("Wrong compiled construction")
    prepare(d,config,a.output/"package");package=contract.load(a.output/"package")
    (a.output/"config_table.h").write_text(native.config_header(package))
    binary=(a.output/"generator").resolve();driver=ROOT/"implementations/public_game_worker.c"
    includes=[ROOT/"evaluation/kemkit",a.output.resolve(),*(Path(x) for x in dep["includes"])]
    command=["cc","-std=c11","-O3","-Wall","-Wextra","-Werror",*[v for x in includes for v in ("-I",str(x))],
             str(driver),str((a.output/"package/adapter.c").resolve()),*dep["libraries"],"-o",str(binary)]
    subprocess.run(command,check=True)
    attack=ROOT/"schemes/hqc/attacks/weight-one-recovery-v1/solve.py";rows=[]
    for trial in range(3):
        generated=subprocess.run([str(binary)],capture_output=True,timeout=30)
        if generated.returncode:rows.append({"trial":trial,"status":"generation-error","exit_code":generated.returncode});continue
        raw=generated.stdout
        if len(raw)<33 or raw[:8]!=b"CKGAME01":raise ValueError("Invalid private generator response")
        lengths=[int.from_bytes(raw[i:i+8],"big") for i in (8,16,24)]
        if lengths!=[config["sizes"][x] for x in ("public_key","ciphertext","shared_secret")] or len(raw)!=33+sum(lengths):raise ValueError("Wrong generator encoding")
        pk,ct=raw[33:33+lengths[0]],raw[33+lengths[0]:-lengths[2]];target=raw[-lengths[2]:]
        public={"scheme_id":"hqc","version":d["release"],"profile_id":config["alias"],"configuration":config["id"],
                "parameters":config["parameters"],"public_key":pk.hex(),"ciphertext":ct.hex()}
        file=a.output/f"public-{trial}.json";file.write_text(json.dumps(public,indent=2,sort_keys=True)+"\n")
        start=time.perf_counter_ns()
        try:
            solved=subprocess.run([sys.executable,str(attack),str(file.resolve())],capture_output=True,timeout=30)
            duration=time.perf_counter_ns()-start
            try:candidate=bytes.fromhex(solved.stdout.decode().strip())
            except (ValueError,UnicodeDecodeError):candidate=b""
            success=solved.returncode==0 and hmac.compare_digest(candidate,target)
            rows.append({"trial":trial,"status":"recovered" if success else "failed","wall_ns":duration,
                         "honest_agreement":bool(raw[32]),"public_artifact":file.name,"public_sha256":sha(file),"exit_code":solved.returncode})
        except subprocess.TimeoutExpired:rows.append({"trial":trial,"status":"timeout","public_artifact":file.name,"public_sha256":sha(file)})
        del raw,target
    result={"format":"crucible-attack-run-v1","scheme":"hqc","release":d["release"],"configuration":config["id"],
            "game":"passive-public-transcript-shared-secret-recovery","attack_sha256":sha(attack),"checker_sha256":sha(__file__),
            "generator_source_sha256":sha(driver),"generator_binary_sha256":sha(binary),"build_command":command,
            "dependency_sha256":sha(a.dependency),"environment":native.host(),"attempts":rows,
            "timing_scope":"Entire Python solver process, including startup and reading the public JSON; generator excluded",
            "verification":"Local reproduction with trusted solver code and a separate verifier process; not an adversarial sandbox",
            "ranking":"Unranked: three public instances do not establish a population success rate or best-attack claim"}
    (a.output/"run.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"attempts":len(rows),"recovered":sum(x["status"]=="recovered" for x in rows)}))


if __name__=="__main__":main()
