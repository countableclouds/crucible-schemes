#!/usr/bin/env python3
"""Rebuild the pinned OpenSSL dependency without relying on another checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tarfile

ARCHIVE_SHA256="243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1"
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--archive",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if sha(a.archive)!=ARCHIVE_SHA256:raise SystemExit("OpenSSL archive differs from pin")
    key=(platform.system(),platform.machine());target={('Darwin','arm64'):'darwin64-arm64-cc',('Darwin','x86_64'):'darwin64-x86_64-cc',('Linux','x86_64'):'linux-x86_64',('Linux','aarch64'):'linux-aarch64'}.get(key)
    if target is None:raise SystemExit("Add a reviewed OpenSSL target for this platform")
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    with tarfile.open(a.archive) as archive:archive.extractall(out/"source",filter="data")
    source=out/"source/openssl-3.6.3";build=out/"build";build.mkdir()
    # Consumers link only libcrypto.a. Keep OpenSSL's mandatory generation step,
    # but avoid build_libs, which also compiles the unused TLS/SSL library.
    commands=[["perl",str(source/"Configure"),target,"no-shared","no-module","no-tests","no-autoload-config","-O3","--prefix="+str(out/"uninstalled")],
              ["make","-j4","build_generated"],
              ["make","-j4","libcrypto.a"]]
    for command in commands:subprocess.run(command,cwd=build,check=True)
    lib=build/"libcrypto.a"
    record={"format":"crucible-dependency-build-v1","source_version":"3.6.3","source_archive_sha256":ARCHIVE_SHA256,
        "source_url":"https://github.com/openssl/openssl/releases/download/openssl-3.6.3/openssl-3.6.3.tar.gz",
        "library":str(lib),"library_sha256":sha(lib),"include":str(build/"include"),"includes":[str(build/"include"),str(source/"include")],
        "commands":commands,"compiler":subprocess.check_output(["cc","--version"],text=True),"system":platform.platform(),
        "builder_sha256":sha(__file__),"configdata_sha256":sha(build/"configdata.pm"),"makefile_sha256":sha(build/"Makefile"),
        "conformance":"Run adapter/library-specific checks separately; a successful compile is not correctness evidence"}
    (out/"artifact.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"library":str(lib),"library_sha256":record["library_sha256"]}))


if __name__=="__main__":main()
