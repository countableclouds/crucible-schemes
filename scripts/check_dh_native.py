#!/usr/bin/env python3
"""Differential byte-conformance check against the preserved DH v7 reference."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/"upstream")]
from crucible_schemes import catalogue as c
from crucible import dh_v7 as ref

class Input(C.Structure): _fields_=[("data",C.POINTER(C.c_ubyte)),("length",C.c_size_t)]
class Buffer(C.Structure): _fields_=[("data",C.POINTER(C.c_ubyte)),("capacity",C.c_size_t),("length",C.c_size_t)]
class Parameter(C.Structure): _fields_=[("name",C.c_char_p),("type",C.c_char_p),("value",C.c_char_p)]
class Config(C.Structure): _fields_=[("id",C.c_char_p),("parameters",C.POINTER(Parameter)),("parameter_count",C.c_size_t),("capacities",C.c_size_t*4)]

def inp(raw):return Input((C.c_ubyte*len(raw)).from_buffer_copy(raw),len(raw))
def buf(n):return Buffer((C.c_ubyte*n)(),n,0)
def value(x):return bytes(x.data[:x.length])
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dependency",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--implementation")
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    dep=c.read(a.dependency)
    if sha(dep["library"])!=dep["library_sha256"]:raise SystemExit("Dependency hash mismatch")
    from crucible_schemes.implementations import select
    d=c.construction("teaching-dh-kem")
    implementation=select(d,a.implementation)
    source=c.local_file(ROOT,implementation["backend"]["adapter"]);binary=a.output/"dh-check.dylib"
    command=["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC", "-dynamiclib" if platform.system()=="Darwin" else "-shared",
             "-I",str(ROOT/"evaluation/kemkit"),*[y for x in dep.get("includes",[dep["include"]]) for y in ("-I",x)],str(source),dep["library"],"-o",str(binary)]
    subprocess.run(command,check=True)
    lib=C.CDLL(str(binary.resolve()));lib.ce_open.argtypes=[C.POINTER(Config),C.POINTER(C.c_void_p)]
    lib.ce_close.argtypes=[C.c_void_p]
    lib.dh_keygen_fixed.argtypes=[C.c_void_p,Input,C.POINTER(Buffer),C.POINTER(Buffer)]
    lib.dh_encapsulate_fixed.argtypes=[C.c_void_p,Input,Input,C.POINTER(Buffer),C.POINTER(Buffer)]
    lib.ce_decapsulate.argtypes=[C.c_void_p,Input,Input,C.POINTER(Buffer)]
    results=[]
    for config in d["configurations"]:
        ps=(Parameter*len(config["parameters"]))(*[Parameter(k.encode(),b"string",str(v).encode()) for k,v in sorted(config["parameters"].items())])
        sizes=config["sizes"];native=Config(config["id"].encode(),ps,len(ps),(C.c_size_t*4)(*[sizes[k] for k in ("public_key","private_key","ciphertext","shared_secret")]))
        state=C.c_void_p();assert lib.ce_open(C.byref(native),C.byref(state))==0
        try:
            profile=ref._profile(config["alias"]);m=ref.exponent_upper_bound(profile)
            for x,r in ((1,2),(m,m-1)):
                sk_bytes=x.to_bytes(sizes["private_key"],"big");r_bytes=r.to_bytes(sizes["private_key"],"big")
                pk,sk,ct,ss,got=[buf(sizes[k]) for k in ("public_key","private_key","ciphertext","shared_secret","shared_secret")]
                assert lib.dh_keygen_fixed(state,inp(sk_bytes),C.byref(pk),C.byref(sk))==0
                assert value(pk)==ref._encode(profile,pow(profile.g,x,profile.p)) and value(sk)==sk_bytes
                assert lib.dh_encapsulate_fixed(state,inp(value(pk)),inp(r_bytes),C.byref(ct),C.byref(ss))==0
                assert value(ct)==ref._encode(profile,pow(profile.g,r,profile.p))
                expected=ref.decapsulate(config["alias"],x,value(ct))
                assert value(ss)==expected
                assert lib.ce_decapsulate(state,inp(sk_bytes),inp(value(ct)),C.byref(got))==0 and value(got)==expected
                assert lib.ce_decapsulate(state,inp(sk_bytes),inp(bytes(sizes["ciphertext"])),C.byref(got))==1
                assert lib.ce_decapsulate(state,inp(bytes(sizes["private_key"])),inp(value(ct)),C.byref(got))==1
            results.append({"configuration":config["id"],"alias":config["alias"],"status":"passed","fixed_cases":2,"invalid_input_cases":4})
        finally:lib.ce_close(state)
    record={"format":"crucible-differential-conformance-v1","construction":"teaching-dh-kem/7","adapter_sha256":sha(source),
            "implementation":{"id":implementation["id"],"sha256":c.digest(implementation)},
            "reference_sha256":sha(ref.__file__),"checker_sha256":sha(__file__),"binary_sha256":sha(binary),"library_sha256":dep["library_sha256"],
            "command":command,"results":results,"scope":"Two deterministic boundary cases per configuration plus rejection checks; not exhaustive implementation correctness or a side-channel audit"}
    (a.output/"record.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"passed_configurations":len(results),"record":str(a.output/"record.json")}))


if __name__=="__main__":main()
