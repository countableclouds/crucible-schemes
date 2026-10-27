#!/usr/bin/env python3
"""Build one admitted Frodo research dimension from pinned portable native source."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crucible_schemes import catalogue as c


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def replace_macro(text, name, value):
    text, count = re.subn(r"(^#define\s+" + re.escape(name) + r"\s+)[^\n]+",
                          lambda m: m[1] + str(value), text, flags=re.M)
    if count != 1:
        raise ValueError("Expected one parameter macro: " + name)
    return text


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--configuration", required=True)
    p.add_argument("--dependency", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    d = c.construction("frodokem", "anchor-research-v3")
    config = c.select(d, configuration=a.configuration)
    dep = c.read(a.dependency)
    original = a.dependency.resolve().parent / "source" / ("liboqs-" + dep["source_commit"])
    core = original / "src/kem/frodokem/external"
    expected = {x["path"]: x["sha256"] for x in dep["sources"]
                if x["path"].startswith("src/kem/frodokem/external/")}
    observed = {str(x.relative_to(original)): sha(x) for x in core.rglob("*") if x.is_file()}
    if not expected or observed != expected or sha(dep["library"]) != dep["library_sha256"]:
        raise ValueError("Base dependency changed")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    shutil.copytree(core, source)
    header = source / "frodo/frodo640shake_params.h"
    text = header.read_text()
    values = {"PARAMS_N": config["parameters"]["n"],
              "CRYPTO_PUBLICKEYBYTES": config["sizes"]["public_key"],
              "CRYPTO_SECRETKEYBYTES": config["sizes"]["private_key"],
              "CRYPTO_CIPHERTEXTBYTES": config["sizes"]["ciphertext"]}
    for name, value in values.items():
        text = replace_macro(text, name, value)
    header.write_text(text)
    (source / "construction.h").write_text(
        '#include <oqs/oqs.h>\n#include <oqs/sha3.h>\n'
        f'#define EXPECTED_CONFIGURATION "{config["id"]}"\n'
        + "".join(f"#define {macro} {config['sizes'][field]}\n" for macro, field in
                  (("PK_BYTES", "public_key"), ("SK_BYTES", "private_key"),
                   ("CT_BYTES", "ciphertext"), ("SS_BYTES", "shared_secret")))
        + '#define KEYGEN OQS_KEM_frodokem_640_shake_keypair\n'
          '#define ENCAPS OQS_KEM_frodokem_640_shake_encaps\n'
          '#define DECAPS OQS_KEM_frodokem_640_shake_decaps\n')
    include = [source, Path(dep["include"])]
    obj = out / "frodo.o"
    library = out / "libconstruction.a"
    commands = [["cc", "-std=c11", "-O3", "-fPIC",
                 *[y for x in include for y in ("-I", str(x))],
                 "-c", str(source / "frodo/frodo640shake.c"), "-o", str(obj)],
                ["ar", "rcs", str(library), str(obj)]]
    for command in commands:
        subprocess.run(command, check=True)
    record = {"format": "crucible-parameterized-native-build-v1",
              "configuration": config["id"], "parameters": config["parameters"],
              "scheme": d["scheme"], "release": d["release"],
              "source_commit": dep["source_commit"], "source_archive_sha256": dep["source_archive_sha256"],
              "library": str(library), "library_sha256": sha(library),
              "libraries": [str(library), dep["library"]], "base_library_sha256": dep["library_sha256"],
              "include": str(source), "includes": [str(x) for x in include],
              "compiler": subprocess.check_output(["cc", "--version"], text=True),
              "commands": commands, "builder_sha256": sha(__file__),
              "source_files": [{"path": str(x.relative_to(source)), "sha256": sha(x)}
                               for x in sorted(source.rglob("*")) if x.is_file()],
              "checks": "Compilation alone supplies no conformance claim; run check_frodo_native.py"}
    (out / "artifact.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"configuration": config["id"], "dependency": str(out / "artifact.json")}))


if __name__ == "__main__":
    main()
