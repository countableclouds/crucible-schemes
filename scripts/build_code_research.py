#!/usr/bin/env python3
"""Build one frozen HQC/McEliece research tuple from the verified liboqs source.

The parameter substitutions follow the preserved builders. Source/configuration
identities and every patched file are recorded. No challenge stage controls code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from crucible_schemes import catalogue as c

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def macro(text,name,value):
    text,n=re.subn(r"(#define\s+"+re.escape(name)+r"\s+)\d+",lambda m:m[1]+str(value),text)
    if n!=1:raise ValueError("Expected exactly one macro: "+name)
    return text


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("scheme",choices=["hqc","classic-mceliece"])
    p.add_argument("--configuration",required=True);p.add_argument("--dependency",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();d=c.construction(a.scheme);config=c.select(d,configuration=a.configuration)
    dep=c.read(a.dependency);original=a.dependency.resolve().parent/"source"/("liboqs-"+dep["source_commit"])
    if sha(dep["library"])!=dep["library_sha256"]:raise ValueError("Base library changed")
    family="hqc/pqc-hqc_hqc-1_ref" if a.scheme=="hqc" else "classic_mceliece/pqclean_mceliece348864_clean"
    core=original/"src/kem"/family;expected={x["path"]:x["sha256"] for x in dep["sources"]}
    for file in core.iterdir():
        if file.is_file() and sha(file)!=expected[str(file.relative_to(original))]:raise ValueError("Base source changed")
    output=a.output.resolve();output.mkdir(parents=True,exist_ok=False)
    source=output/"source";shutil.copytree(core,source);params=config["parameters"]
    if a.scheme=="hqc":
        rows=c.read(ROOT/"upstream/crucible/data/hqc_model_profiles.json")["profiles"]
        candidates=[r for r in rows if (r["n"],r["weight"],r["rs_length"],r["rm_length"])==(params["n"],params["secret_weight"],params["rs_length"],params["rm_length"])]
        if len(candidates)!=1:raise ValueError("No unique frozen tuple")
        r=candidates[0]
        if r["encryption_weight"]!=params["encryption_weight"] or r["error_weight"]!=params["error_weight"]:raise ValueError("Tuple mismatch")
        path=source/"parameters.h";text=path.read_text()
        values={"PARAM_N":r["n"],"PARAM_N1":r["rs_length"],"PARAM_N2":r["rm_length"],"PARAM_N1N2":r["code_length"],
                "PARAM_OMEGA":r["weight"],"PARAM_OMEGA_R":r["encryption_weight"],"PARAM_OMEGA_E":r["error_weight"],
                "PARAM_DELTA":r["rs_delta"],"PARAM_G":2*r["rs_delta"]+1,"PARAM_SECURITY":0,"PARAM_DFR_EXP":128,
                "PARAM_N_MU":r["barrett_mu"],"UTILS_REJECTION_THRESHOLD":r["rejection_threshold"]}
        for name,value in values.items():text=macro(text,name,value)
        text,n=re.subn(r"#define RS_POLY_COEFS.*?(?=\n\n#define SEED_BYTES)","#define RS_POLY_COEFS "+", ".join(map(str,r["rs_generator"])),text,flags=re.S)
        if n!=1:raise ValueError("RS polynomial replacement mismatch")
        path.write_text(text);path=source/"api.h";text=path.read_text()
        for key,name in (("public_key","CRYPTO_PUBLICKEYBYTES"),("private_key","CRYPTO_SECRETKEYBYTES"),("ciphertext","CRYPTO_CIPHERTEXTBYTES")):text=macro(text,name,config["sizes"][key])
        path.write_text(text)
        flags=["-DHQC_ARCH_REF=1","-DPQCHQC_NAMESPACE_PREFIX=PQCHQC_HQC1_C_","-DUSE_OQS_RANDOMBYTES"]
        header='#define PQCHQC_NAMESPACE_PREFIX PQCHQC_HQC1_C_\n#include "api.h"\n#define PK_BYTES CRYPTO_PUBLICKEYBYTES\n#define SK_BYTES CRYPTO_SECRETKEYBYTES\n#define CT_BYTES CRYPTO_CIPHERTEXTBYTES\n#define KEYGEN crypto_kem_keypair\n#define ENCAPS crypto_kem_enc\n#define DECAPS crypto_kem_dec\n'
    else:
        n=params["n"];path=source/"params.h";path.write_text(macro(path.read_text(),"SYS_N",n))
        path=source/"api.h";text=path.read_text()
        for key,name in (("public_key","PUBLICKEYBYTES"),("private_key","SECRETKEYBYTES")):text=macro(text,"PQCLEAN_MCELIECE348864_CLEAN_CRYPTO_"+name,config["sizes"][key])
        path.write_text(text);path=source/"encrypt.c";text=path.read_text()
        if "SYS_T * 2" not in text:raise ValueError("FixedWeight sampling substitution missing")
        path.write_text(text.replace("SYS_T * 2",str(params["fixed_weight_sampling_batch"])))
        flags=["-Dold_gas_syntax"]
        header='#include "api.h"\n#define PK_BYTES PQCLEAN_MCELIECE348864_CLEAN_CRYPTO_PUBLICKEYBYTES\n#define SK_BYTES PQCLEAN_MCELIECE348864_CLEAN_CRYPTO_SECRETKEYBYTES\n#define CT_BYTES PQCLEAN_MCELIECE348864_CLEAN_CRYPTO_CIPHERTEXTBYTES\n#define KEYGEN PQCLEAN_MCELIECE348864_CLEAN_crypto_kem_keypair\n#define ENCAPS PQCLEAN_MCELIECE348864_CLEAN_crypto_kem_enc\n#define DECAPS PQCLEAN_MCELIECE348864_CLEAN_crypto_kem_dec\n'
    (source/"construction.h").write_text('#define EXPECTED_CONFIGURATION "'+config["id"]+'"\n'+header)
    include=[source,Path(dep["include"]),original/"src/common/pqclean_shims"]
    commands=[];objects=[]
    for file in sorted(source.glob("*.c")):
        obj=output/(file.stem+".o")
        cmd=["cc","-std=c99","-O3",*flags,*[y for x in include for y in ("-I",str(x))],"-c",str(file),"-o",str(obj)]
        subprocess.run(cmd,check=True,capture_output=True);commands.append(cmd);objects.append(str(obj))
    library=output/"libconstruction.a";cmd=["ar","rcs",str(library),*objects];subprocess.run(cmd,check=True);commands.append(cmd)
    record={"format":"crucible-parameterized-native-build-v1","configuration":config["id"],"parameters":params,
            "scheme":d["scheme"],"release":d["release"],"source_commit":dep["source_commit"],"source_archive_sha256":dep["source_archive_sha256"],
            "library":str(library),"library_sha256":sha(library),"libraries":[str(library),dep["library"]],
            "include":str(source),"includes":[str(x) for x in include],"base_library_sha256":dep["library_sha256"],
            "compiler":subprocess.check_output(["cc","--version"],text=True),"commands":commands,"builder_sha256":sha(__file__),
            "source_files":[{"path":str(x.relative_to(source)),"sha256":sha(x)} for x in sorted(source.rglob("*")) if x.is_file()],
            "checks":"No correctness claim added by compiling; independent checks and benchmark outcomes are separate evidence"}
    (output/"artifact.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"configuration":config["id"],"dependency":str(output/"artifact.json")}))


if __name__=="__main__":main()
