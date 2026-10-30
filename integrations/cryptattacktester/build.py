#!/usr/bin/env python3
"""Verify and build a local CAT archive; never download or vendor its source."""
import argparse
import hashlib
import json
import platform
from pathlib import Path
import shutil
import subprocess
import tarfile

ARCHIVE_SHA256 = "691e21b9829bd49e715016b4a4e7988a56d4c5ebd46eb252029f5b9e754df812"
VERSION = "20231020"


def build(archive, output):
    if archive.stat().st_size > 10_000_000 or hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("CAT archive hash mismatch")
    output.mkdir(parents=True, exist_ok=False)
    with tarfile.open(archive) as tf:
        members = tf.getmembers()
        if len(members) > 2000 or sum(m.size for m in members) > 100_000_000:
            raise ValueError("Archive limits exceeded")
        for m in members:
            p = Path(m.name)
            if p.is_absolute() or '..' in p.parts or p.parts[0] != 'cryptattacktester-'+VERSION or not (m.isdir() or m.isfile()):
                raise ValueError("Unsafe archive member")
        tf.extractall(output, filter='data')
    source = output/('cryptattacktester-'+VERSION)
    bridge = Path(__file__).with_name('bridge.cpp')
    shutil.copyfile(bridge, source/'crucible_bridge.cpp')
    subprocess.run(['make','-j2','predictedcp','circuitcost'],cwd=source,check=True,timeout=600)
    command = ['g++','-fPIC','-std=gnu++11','-O','-Wall','-Wextra','-o','crucible_bridge','crucible_bridge.cpp','lib.so','-lmpfi','-lmpfr','-lgmp','-lcrypto','-Wl,-rpath,'+str(source.resolve())]
    subprocess.run(command,cwd=source,check=True,timeout=120)
    receipt = {'format':'crucible-cat-build-v1','version':VERSION,'archive_sha256':ARCHIVE_SHA256,
      'bridge_sha256':hashlib.sha256(bridge.read_bytes()).hexdigest(),
      'builder_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
      'platform':platform.platform(),'machine':platform.machine(),
      'compiler':subprocess.check_output(['g++','--version'],text=True).splitlines()[0],
      'dependencies':subprocess.check_output(['dpkg-query','-W','libmpfi-dev','libmpfr-dev','libgmp-dev','libssl-dev'],text=True).splitlines(),
      'build_command':command,
      'binaries':{name:hashlib.sha256((source/name).read_bytes()).hexdigest() for name in ['lib.so','predictedcp','circuitcost','crucible_bridge']}}
    (output/'build.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(source/'crucible_bridge')


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();build(a.archive,a.output)
