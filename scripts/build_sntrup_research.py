#!/usr/bin/env python3
"""Rebuild the exact archived sntrup research core with a common native interface."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "upstream")]
from crucible_schemes import catalogue as c
from crucible.ntru_reference import encoded_length

ARCHIVE_SHA256 = "280e5dad090144446a49cc0e283163b8167a7961f5ccb183817501fcc3b695ce"
CORE_SHA256 = "40fc66dcb74cf4aedc0c096e2da6e711cc7d2d6d3da3115a9a4c3a3b5567aa16"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Pinned reference substitution mismatch")
    return text.replace(old, new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--dependency", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    dep = c.read(args.dependency)
    if sha(args.archive) != ARCHIVE_SHA256 or sha(dep["library"]) != dep["library_sha256"]:
        raise ValueError("Dependency identity mismatch")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tarfile.open(args.archive) as archive:
        archive.extractall(out / "original", filter="data")
    original = out / "original/ntruprime-20201007/Reference_Implementation/kem/sntrup761"
    source = out / "source"
    shutil.copytree(original, source)
    text = (original / "kem.c").read_text()
    text = once(text, "typedef small Inputs[p];", "typedef small *Inputs;")
    text = text.replace("  Inputs r;", "  small r[p];")
    text = once(text, """static void Short_random(small *out)
{
  uint32 L[p];
  int i;

  for (i = 0;i < p;++i) L[i] = urandom32();
  Short_fromlist(out,L);
}""", """static uint32 Uniform_below(uint32 bound)
{
  uint32 x, threshold = (uint32)(-bound) % bound;
  do { x = urandom32(); } while (x < threshold);
  return x % bound;
}

static void Short_random(small *out)
{
  int positions[p], i, j, t;
  for (i = 0; i < p; ++i) { positions[i] = i; out[i] = 0; }
  for (i = 0; i < w; ++i) {
    j = i + Uniform_below(p-i);
    t = positions[i]; positions[i] = positions[j]; positions[j] = t;
    out[positions[i]] = Uniform_below(2) ? 1 : -1;
  }
}""")
    text = once(text, "(((urandom32()&0x3fffffff)*3)>>30)-1", "(int)Uniform_below(3)-1")
    text = text.split("/* ----- crypto_kem API */")[0]
    if hashlib.sha256(text.encode()).hexdigest() != CORE_SHA256:
        raise ValueError("Adapted core differs from the archived research implementation")
    (source / "ntru_tier_kem.c").write_text(text)
    (source / "params.h").write_text("#define p active_p\n#define q active_q\n#define w active_w\n#define Rq_bytes active_pk\n#define Rounded_bytes active_rounded\n")
    configs = c.construction("sntrup", "3")["configurations"]
    table = []
    for row in configs:
        params = row["parameters"]
        table.append('{"' + row["id"] + '",{' + ','.join(map(str, (params["p"], params["q"], params["w"], row["sizes"]["public_key"], encoded_length(params["p"], (params["q"] + 2) // 3)))) + '}}')
    (source / "ntru_configurations.h").write_text(
        'static const struct {const char *id; int values[5];} configurations[] = {\n' + ',\n'.join(table) + '\n};\n')
    (source / "randombytes.h").write_text('void crucible_ntru_randombytes(unsigned char *, unsigned long long);\n#define randombytes crucible_ntru_randombytes\n')
    wrapper = ROOT / "implementations/sntrup_research_core.c"
    header = ROOT / "implementations/sntrup_research_core.h"
    shutil.copyfile(wrapper, source / wrapper.name)
    shutil.copyfile(header, source / header.name)
    include = [source, source / "subroutines", *map(Path, dep["includes"])]
    units = [source / "sntrup_research_core.c", *[source / name for name in
             ("Decode.c", "Encode.c", "int32.c", "uint32.c", "subroutines/crypto_hash_sha512.c", "subroutines/crypto_sort_uint32.c")]]
    commands, objects = [], []
    for i, file in enumerate(units):
        obj = out / f"source-{i}.o"
        cmd = ["cc", "-std=c11", "-O3", "-fPIC", "-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-parameter",
               "-DCRYPTO_NAMESPACE(x)=x", *[y for x in include for y in ("-I", str(x))], "-c", str(file), "-o", str(obj)]
        subprocess.run(cmd, check=True)
        commands.append(cmd)
        objects.append(str(obj))
    library = out / "libconstruction.a"
    cmd = ["ar", "rcs", str(library), *objects]
    subprocess.run(cmd, check=True)
    commands.append(cmd)
    record = {"format": "crucible-parameterized-native-build-v1", "scheme": "sntrup", "release": "3",
              "configurations": [x["id"] for x in configs], "source_archive_sha256": ARCHIVE_SHA256,
              "source_url": "https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz",
              "adapted_core_sha256": CORE_SHA256, "builder_sha256": sha(__file__),
              "library": str(library), "library_sha256": sha(library), "libraries": [str(library), dep["library"]],
              "base_library_sha256": dep["library_sha256"], "include": str(source), "includes": [str(x) for x in include],
              "compiler": subprocess.check_output(["cc", "--version"], text=True), "commands": commands,
              "source_files": [{"path": str(x.relative_to(source)), "sha256": sha(x)} for x in sorted(source.rglob("*")) if x.is_file()],
              "randomness": "OpenSSL system-seeded CSPRNG; exact rejection samplers retained; no timing includes Python or pipe overhead"}
    (out / "artifact.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"configurations": len(configs), "dependency": str(out / "artifact.json")}))


if __name__ == "__main__":
    main()
