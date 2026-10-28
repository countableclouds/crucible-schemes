#!/usr/bin/env python3
"""Explicit, local-only RSA diagnosis. Never a resource publication or retry."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import time

from instrument import instrument, ORIGINAL_SHA256

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONFIGS = ("a87d9fe30374f9510cd69d73b24884dc64571523ac40a4112955312df1d50b7e",
           "d417e3f4e5be8f9439a0af6bc797b1d8c233306794f6c14070c6f04bbbee8cc0")
BOUNDS = {"seconds": 5, "candidates": 131072, "pairs": 64,
          "outer_seconds": 180, "file_bytes": 32000000, "stdout_bytes": 2048}
REASONS = {"success", "capacity", "clock-read", "deadline", "candidate-limit", "pair-limit", "unclassified-error"}
FLAGS = ["-std=c11", "-O3", "-Wall", "-Wextra", "-Werror"]
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
PROFILE_SHA = "b0bf24d635bddffae9bba6ee9d2fa5a7a6b8e088f19d71b35b44698461ba7580"
OPENSSL_SHA = "243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1"


def require(ok, message):
    if not ok: raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(raw): return hashlib.sha256(raw).hexdigest()
def hashed(value): return {**value, "sha256": sha(canonical(value))}
def keys(value, expected): require(type(value) is dict and set(value) == set(expected), "Unexpected diagnostic fields")
def integer(value, maximum): return type(value) is int and 0 <= value <= maximum
def hash_string(value): return type(value) is str and re.fullmatch("[a-f0-9]{64}", value) is not None


def read_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate diagnostic field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite diagnostic number")))


def schedule():
    return [{"configuration": config, "mode": mode, "trial": trial}
            for config in CONFIGS for mode in ("native", "massif") for trial in range(2)]


def plan():
    original = (ROOT/"implementations/rsa_research_adapter.c").read_bytes()
    generated = instrument(original)
    profile = (ROOT/"profiles/linux-massif-worker-v2.json").read_bytes()
    require(sha(profile) == PROFILE_SHA, "Massif profile changed")
    definition_path = "schemes/rsa-kem/constructions/4/definition.json"
    definition = read_json((ROOT/definition_path).read_bytes())
    rows = {r["id"]: {"parameters": r["parameters"], "sizes": r["sizes"]}
            for r in definition["configurations"] if r["id"] in CONFIGS}
    require(set(rows) == set(CONFIGS), "Diagnostic configurations missing")
    for identifier, row in rows.items():
        require(identifier == sha(canonical({"format": "crucible-configuration-v1", "scheme": "rsa-kem",
            "release": "4", "specification": definition["specification_sha256"], "parameters": row["parameters"]})), "Configuration changed")
    sources = [HERE/"instrument.py", HERE/"diagnose.py", HERE/"driver.c",
               ROOT/"implementations/rsa_research_adapter.c", ROOT/"evaluation/kemkit/ce_kem.h",
               ROOT/definition_path, ROOT/"profiles/linux-massif-worker-v2.json"]
    git = lambda *args: subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()
    return hashed({"format": "crucible-rsa-diagnostic-plan-v1", "scope": "diagnosis-only-not-resource-data",
        "source": {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
                   "files": {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sources}},
        "original_adapter_sha256": ORIGINAL_SHA256, "generated_adapter_sha256": sha(generated),
        "bounds": BOUNDS, "flags": FLAGS, "configurations": rows,
        "massif_options": read_json(profile)["options"], "schedule": schedule()})


def readout(raw, sizes):
    require(type(raw) is bytes and len(raw) <= BOUNDS["stdout_bytes"], "Invalid diagnostic output size")
    event = read_json(raw)
    keys(event, {"ce_status", "reason", "candidates", "pairs", "public_bytes", "private_bytes"})
    require(type(event["ce_status"]) is int and event["ce_status"] in (0, 2, 4)
            and type(event["reason"]) is str and event["reason"] in REASONS, "Invalid diagnostic cause")
    require(integer(event["candidates"], BOUNDS["candidates"]) and integer(event["pairs"], BOUNDS["pairs"]), "Invalid diagnostic counters")
    expected_status = 0 if event["reason"] == "success" else 2 if event["reason"] == "capacity" else 4
    require(event["ce_status"] == expected_status, "Contradictory diagnostic cause")
    require(event["pairs"] > 0 or event["candidates"] == 0, "Candidates without a factor pair")
    require(event["reason"] != "capacity" or event["pairs"] == event["candidates"] == 0, "Capacity failure after sampling")
    require(event["reason"] != "success" or event["candidates"] > 0 and event["pairs"] > 0, "Success without sampling")
    require(event["reason"] != "candidate-limit" or event["candidates"] == BOUNDS["candidates"], "Candidate limit not reached")
    require(event["reason"] != "pair-limit" or event["pairs"] == BOUNDS["pairs"], "Pair limit not reached")
    for field, size in (("public_bytes", sizes["public_key"]), ("private_bytes", sizes["private_key"])):
        require(integer(event[field], size) and event[field] == (size if event["ce_status"] == 0 else 0), "Unexpected output lengths")
    return event


def config_header(declared):
    lines = []
    for i, identifier in enumerate(CONFIGS):
        params = declared["configurations"][identifier]["parameters"]
        lines.append(f'static const ce_parameter p{i}[]={{' +
            '{"modulus_bits","integer",' + json.dumps(str(params['modulus_bits'])) + '},' +
            '{"transcript_profile","string",' + json.dumps(params['transcript_profile']) + '}};')
    lines.append('static const ce_config ce_configs[]={')
    for i, identifier in enumerate(CONFIGS):
        caps = ','.join(str(declared['configurations'][identifier]['sizes'][k]) for k in ('public_key','private_key','ciphertext','shared_secret'))
        lines.append('{' + json.dumps(identifier) + f',p{i},2,{{{caps}}}' + '},')
    lines.append('}; static const size_t ce_config_count=2;')
    return ('\n'.join(lines)+'\n').encode()


def artifact(path):
    require(not path.is_symlink() and path.stat().st_size <= BOUNDS["file_bytes"], "Diagnostic trace exceeds bound")
    return {"path": path.name, "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


def audit(directory):
    directory = Path(directory)
    require((directory/"receipt.json").stat().st_size <= 256000, "Diagnostic receipt exceeds bound")
    document = read_json((directory/"receipt.json").read_bytes())
    keys(document, {"format", "plan", "build", "instrument", "attempts", "sha256"})
    require(document["format"] == "crucible-rsa-diagnostic-v1", "Wrong diagnostic format")
    require(document["sha256"] == sha(canonical({k: v for k, v in document.items() if k != "sha256"})), "Diagnostic receipt hash differs")
    require(canonical(document["plan"]) == canonical(plan()), "Diagnostic plan or source differs")
    require((directory/"plan.json").stat().st_size <= 256000 and (directory/"plan.json").read_bytes() == canonical(document["plan"]), "Original plan differs")
    build = document["build"]
    keys(build, {"status", "binary_sha256", "dependency_sha256", "library_sha256", "compiler", "flags", "compiled_inputs"})
    require(build["status"] in ("complete", "failed") and build["flags"] == FLAGS, "Invalid diagnostic build")
    require(all(hash_string(build[k]) for k in ("binary_sha256", "dependency_sha256", "library_sha256"))
            if build["status"] == "complete" else all(build[k] is None for k in ("binary_sha256", "dependency_sha256", "library_sha256")), "Missing diagnostic build identity")
    require(type(build["compiler"]) is str and len(build["compiler"]) <= 4096, "Invalid compiler identity")
    require(build["status"] != "complete" or bool(build["compiler"]), "Missing compiler identity")
    require(type(build["compiled_inputs"]) is dict and len(build["compiled_inputs"]) <= 256 and all(
        type(k) is str and len(k) <= 4096 and hash_string(v) for k,v in build["compiled_inputs"].items()), "Invalid compiler input inventory")
    require(bool(build["compiled_inputs"]) == (build["status"] == "complete"), "Missing compiler inputs")
    if build["status"] == "complete":
        for name, expected_hash in (("rsa-diagnostic", build["binary_sha256"]),
                                    ("dependency.json", build["dependency_sha256"])):
            path = directory/name
            require(not path.is_symlink() and path.is_file() and sha(path.read_bytes()) == expected_hash, "Retained build artifact differs")
        dependency = read_json((directory/"dependency.json").read_bytes())
        require(dependency.get("source_archive_sha256") == OPENSSL_SHA and dependency.get("library_sha256") == build["library_sha256"], "Pinned dependency identity differs")
        for name, expected_hash in (("driver.c", sha((HERE/"driver.c").read_bytes())),
                ("adapter.c", document["plan"]["generated_adapter_sha256"]),
                ("ce_kem.h", sha((ROOT/"evaluation/kemkit/ce_kem.h").read_bytes())),
                ("config_table.h", sha(config_header(document["plan"])))):
            require(build["compiled_inputs"].get(name) == expected_hash, "Compiled diagnostic source differs")
            path = directory/name
            require(not path.is_symlink() and path.is_file() and sha(path.read_bytes()) == expected_hash, "Retained diagnostic source differs")
    tool = document["instrument"]
    keys(tool, {"version", "sha256", "os", "architecture"})
    require(hash_string(tool["sha256"]) and all(type(tool[k]) is str and 0 < len(tool[k]) <= 4096 for k in ("version", "os", "architecture")), "Invalid instrument identity")
    require(tool["os"] == "Linux", "Diagnostic instrument requires Linux")
    attempts = document["attempts"]
    require(type(attempts) is list and len(attempts) == 8, "Incomplete diagnostic schedule")
    for index, (row, expected) in enumerate(zip(attempts, schedule())):
        keys(row, {*expected, "outcome", "exit_code", "process_wall_ns", "readout", "trace"})
        require(all(type(row[k]) is type(v) and row[k] == v for k, v in expected.items()), "Diagnostic schedule differs")
        require(row["outcome"] in ("success", "adapter-error", "process-error", "signal", "timeout", "launch-error", "invalid-readout", "not-run"), "Unknown process outcome")
        require(row["outcome"] == "not-run" if build["status"] == "failed" else row["outcome"] != "not-run", "Build/outcome mismatch")
        code = row["exit_code"]
        require(code is None if row["outcome"] in ("not-run", "timeout", "launch-error") else type(code) is int and -255 <= code <= 255, "Invalid exit code")
        require(row["process_wall_ns"] is None if row["outcome"] == "not-run" else integer(row["process_wall_ns"], 3600_000_000_000), "Invalid controller duration")
        if row["outcome"] in ("success", "adapter-error"):
            require(code == 0, "Readout needs process success")
            event = readout(canonical(row["readout"]), document["plan"]["configurations"][row["configuration"]]["sizes"])
            require((event["ce_status"] == 0) == (row["outcome"] == "success"), "Adapter outcome differs")
        else:
            require(row["readout"] is None, "Untrusted partial readout retained")
            if row["outcome"] == "signal": require(code < 0, "Missing signal exit")
            if row["outcome"] == "process-error": require(code > 0, "Missing failed exit")
            if row["outcome"] == "invalid-readout": require(code == 0, "Invalid readout status differs")
        if row["trace"] is not None:
            item = row["trace"]; keys(item, {"path", "bytes", "sha256"})
            require(row["mode"] == "massif" and row["outcome"] != "not-run" and item["path"] == f"attempt-{index}.massif", "Unexpected trace")
            path = directory/item["path"]
            require(not path.is_symlink() and path.is_file() and integer(item["bytes"], BOUNDS["file_bytes"]) and hash_string(item["sha256"])
                    and path.stat().st_size == item["bytes"] and artifact(path) == item, "Diagnostic trace identity differs")
        elif row["mode"] == "massif" and row["outcome"] in ("success", "adapter-error"):
            raise ValueError("Missing instrument trace")
    return {"attempts": 8, "adapter_successes": sum(x["outcome"] == "success" for x in attempts), "scope": "Diagnostic receipt consistency, not resource measurements or independent reproduction"}


def run(dependency, output):
    require(platform.system() == "Linux", "Diagnostic experiment requires Linux")
    tool = shutil.which("valgrind", path=ENV["PATH"])
    require(tool is not None, "Diagnostic experiment requires Valgrind")
    require(not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT), "Commit reviewed diagnostic sources before running")
    declared = plan(); out = Path(output).resolve(); out.mkdir(parents=True, exist_ok=False)
    (out/"plan.json").write_bytes(canonical(declared))
    tool_record = {"version": subprocess.check_output([tool, "--version"], env=ENV, text=True).strip(),
                   "sha256": sha(Path(tool).read_bytes()), "os": platform.system(), "architecture": platform.machine()}
    build = {"status": "failed", "binary_sha256": None, "dependency_sha256": None, "library_sha256": None, "compiler": "", "flags": FLAGS, "compiled_inputs": {}}
    def limits():
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (BOUNDS["file_bytes"], BOUNDS["file_bytes"]))
    binary = out/"rsa-diagnostic"
    try:
        dep_raw = Path(dependency).read_bytes(); dep = read_json(dep_raw)
        library = Path(dep["library"]).resolve(strict=True)
        require(dep["source_archive_sha256"] == OPENSSL_SHA and sha(library.read_bytes()) == dep["library_sha256"], "Pinned dependency differs")
        includes = [Path(p).resolve(strict=True) for p in dep["includes"]]
        require(library.suffix == ".a" and includes and all(p.is_dir() for p in includes), "Explicit static dependency required")
        (out/"dependency.json").write_bytes(dep_raw)
        for name in ("driver.c",): shutil.copyfile(HERE/name, out/name)
        shutil.copyfile(ROOT/"evaluation/kemkit/ce_kem.h", out/"ce_kem.h")
        (out/"adapter.c").write_bytes(instrument((ROOT/"implementations/rsa_research_adapter.c").read_bytes()))
        (out/"config_table.h").write_bytes(config_header(declared))
        compiler = subprocess.check_output(["cc", "--version"], env=ENV, text=True).strip()
        require(0 < len(compiler) <= 4096, "Invalid compiler identity")
        subprocess.run(["cc", *FLAGS, "-MMD", "-MF", str(out/"headers.d"), "-MT", "object", *[v for p in includes for v in ("-I", str(p))],
            str(out/"driver.c"), str(library), "-o", str(binary)], env=ENV, cwd=out,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=True, preexec_fn=limits)
        tokens = shlex.split((out/"headers.d").read_text().replace("\\\n", " "))
        require(tokens and tokens[0] == "object:", "Invalid compiler dependency record")
        inputs = {}
        for name in tokens[1:]:
            path = Path(name).resolve()
            inputs[str(path.relative_to(out)) if path.is_relative_to(out) else str(path)] = sha(path.read_bytes())
        build = {"status": "complete", "binary_sha256": sha(binary.read_bytes()), "dependency_sha256": sha(dep_raw),
                 "library_sha256": sha(library.read_bytes()), "compiler": compiler, "flags": FLAGS, "compiled_inputs": inputs}
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        pass  # Explicit build failure below; no guessed adapter cause.
    attempts = []
    for index, case in enumerate(schedule()):
        row = {**case, "outcome": "not-run", "exit_code": None, "process_wall_ns": None, "readout": None, "trace": None}
        trace = out/f"attempt-{index}.massif"
        if build["status"] == "complete":
            command = [str(binary), case["configuration"]]
            if case["mode"] == "massif": command = [tool, *declared["massif_options"], "--massif-out-file="+str(trace), "--log-file=/dev/null", *command]
            start = time.monotonic_ns()
            with tempfile.TemporaryFile() as stdout:
                try:
                    result = subprocess.run(command, env=ENV, cwd=out, stdin=subprocess.DEVNULL,
                        stdout=stdout, stderr=subprocess.DEVNULL, timeout=BOUNDS["outer_seconds"], preexec_fn=limits)
                    row["exit_code"] = result.returncode
                    row["outcome"] = "signal" if result.returncode < 0 else "process-error" if result.returncode else "invalid-readout"
                    if result.returncode == 0:
                        stdout.seek(0)
                        try:
                            event = readout(stdout.read(BOUNDS["stdout_bytes"]+1), declared["configurations"][case["configuration"]]["sizes"])
                            row.update(readout=event, outcome="success" if event["ce_status"] == 0 else "adapter-error")
                        except (ValueError, TypeError, RecursionError): pass
                except subprocess.TimeoutExpired: row["outcome"] = "timeout"
                except OSError: row["outcome"] = "launch-error"
                row["process_wall_ns"] = time.monotonic_ns() - start
            if trace.is_file(): row["trace"] = artifact(trace)
        attempts.append(row)
        # Checkpoint the fixed prefix; the final auditor still requires all eight.
        receipt = hashed({"format": "crucible-rsa-diagnostic-v1", "plan": declared,
                          "build": build, "instrument": tool_record, "attempts": attempts})
        temporary = out/"receipt.tmp"; temporary.write_bytes(canonical(receipt)); temporary.replace(out/"receipt.json")
    if build["status"] == "complete": require(sha(library.read_bytes()) == build["library_sha256"], "Linked dependency changed during diagnosis")
    return audit(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "audit")); parser.add_argument("directory", type=Path)
    parser.add_argument("--dependency", type=Path)
    args = parser.parse_args()
    if args.action == "run" and args.dependency is None: parser.error("run requires an explicit pinned dependency")
    print(json.dumps(run(args.dependency, args.directory) if args.action == "run" else audit(args.directory), sort_keys=True))
