"""Durable, serial reference measurements with explicit reuse of audited evidence.

This is a trusted operator's local store, not an execution service or attestation.
The existing native workflow remains the only measurement implementation.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import uuid

from . import catalogue as c, implementations, workflow, projection
from . import shared_dependencies
from .native_v3 import native

PROFILE = "crucible-reference-machine-v1"
REQUEST = "crucible-reference-request-v1"
from .reference_reports import FORMAT as BATCH, rebuild, render
ROOT = Path(__file__).resolve().parents[1]


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    """Durable atomic replacement; unfinished attempts survive operator interruption."""
    path = Path(path)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("x") as stream:
            json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n"); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def durable(path):
    path = Path(path).resolve()
    if any(path.is_relative_to(root) for root in (Path("/tmp").resolve(), Path("/var/tmp").resolve())):
        raise ValueError("Reference profiles, stores and dependencies must be outside temporary directories")
    return path


@contextmanager
def serial(store):
    store = durable(store); store.mkdir(parents=True, exist_ok=True)
    # Never unlink this inode: that would allow a third process to bypass a waiter.
    with (store / ".reference.lock").open("a+") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another reference operation is using this store; wait for it to finish") from error
        try: yield store
        finally: fcntl.flock(lock, fcntl.LOCK_UN)


@contextmanager
def pinned(cpu):
    if platform.system() != "Linux" or type(cpu) is not int or cpu < 0:
        raise ValueError("The reference worker requires Linux and one explicit CPU")
    previous = os.sched_getaffinity(0)
    if cpu not in previous: raise ValueError("Reference CPU is unavailable to this process")
    os.sched_setaffinity(0, {cpu})
    try: yield
    finally: os.sched_setaffinity(0, previous)


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def header_digest(root):
    root = Path(root)
    return c.digest([(str(p.relative_to(root)), sha(p)) for p in sorted(root.rglob("*")) if p.is_file()])


def memory_topology(root=Path("/sys/devices/system/memory")):
    size=int((root/"block_size_bytes").read_text().strip(),16)
    blocks=[{"block":p.name,"state":(p/"state").read_text().strip()}
            for p in sorted(root.glob("memory[0-9]*")) if (p/"state").is_file()]
    if size<=0 or not blocks or any(p["state"] not in ("online","offline") for p in blocks):
        raise ValueError("Reference memory topology is missing or changing")
    return {"block_size_bytes":size,"blocks":blocks}


def capture():
    """Stable comparison facts; sampled frequency/load are observations, not identity."""
    if platform.system() != "Linux": raise ValueError("Reference profiles currently require Linux")
    if any(os.environ.get(key) for key in shared_dependencies.BUILD_ENVIRONMENT):
        raise ValueError("Reference builds do not accept compiler or toolchain environment overrides")
    environment, observations = projection.comparison_environment(native.host())
    if not environment["identified"] or len(environment["cpu_affinity"]) != 1:
        raise ValueError("Reference measurements need an identified CPU and single-CPU affinity")
    observations["usable_ram_bytes"]=projection.usable_ram_bytes(environment.pop("memory",None))
    tools = {}
    for name in ("cc", "clang", "ar", "ld", "valgrind"):
        found = shutil.which(name)
        if found is None:
            tools[name] = None
        else:
            path = Path(found).resolve()
            tools[name] = {"path": str(path), "sha256": sha(path), "version": command(name, "--version")}
    if tools["cc"] is None or tools["clang"] is None:
        raise ValueError("The reference toolchain needs cc and clang")
    resource = Path(command("clang", "-print-resource-dir")) / "include"
    features=sorted({line.split(":",1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                     if ":" in line and line.split(":",1)[0].strip() in ("Features","flags")})
    governors={p.name:{name:(p/name).read_text().strip() for name in
                      ("scaling_governor","scaling_min_freq","scaling_max_freq") if (p/name).is_file()}
               for p in sorted(Path("/sys/devices/system/cpu/cpufreq").glob("policy*"))}
    identity = {"environment": environment, "memory_topology":memory_topology(), "tools": tools,
        "online_cpus":Path("/sys/devices/system/cpu/online").read_text().strip(),
        "cpu_features":features,"guest_frequency_policy":governors or "not exposed",
        "os_release_sha256": sha("/etc/os-release"), "libc": command("ldd", "--version"),
        "system_packages_sha256": c.digest(command("dpkg-query", "-W", "-f=${Package}=${Version}\n").splitlines()),
        "python": {"version": platform.python_version(), "binary_sha256": sha(sys.executable)},
        "compiler_target": command("cc", "-dumpmachine"),
        "compiler_macros_sha256": c.digest(command("cc", "-dM", "-E", "-x", "c", "/dev/null")),
        "system_headers_sha256": header_digest("/usr/include"),
        "compiler_headers_sha256": header_digest(resource)}
    observations.update(captured_utc=now(), load_average=list(os.getloadavg()),
        available_memory=next((line for line in Path("/proc/meminfo").read_text().splitlines()
                               if line.startswith("MemAvailable:")), None))
    return identity, observations


def initialize(path, name, physical_host, cpu=0):
    """Explicitly establish a new epoch; checking never silently updates it."""
    path = durable(path); c.slug(name)
    if path.exists(): raise FileExistsError(path)
    if not isinstance(physical_host, dict) or not physical_host:
        raise ValueError("Provide a nonempty physical-host/VM declaration; omit personal identifiers")
    with pinned(cpu): identity, observations = capture()
    profile = {"format": PROFILE, "name": name, "cpu": cpu,
        "physical_host": physical_host, "machine": identity,
        "memory":{"baseline_usable_ram_bytes":observations["usable_ram_bytes"],
                  "usable_ram_tolerance_bytes":1024*1024},
        "policy": {"concurrency": 1, "threads": 1, "frequency": "OS-managed",
                   "sampling": workflow.SAMPLING, "native_profile": "serialized-native-honest-v3"},
        "scope": "Operator-declared reference environment; not attested, fixed-frequency or isolated from physical-host load."}
    profile["sha256"] = c.digest(profile)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation: two initialization processes must not replace an epoch.
    workflow.write(path, profile)
    return {"profile": str(path), "sha256": profile["sha256"], "observations": observations}


def load_profile(path):
    profile = c.read(path)
    if profile.get("format") != PROFILE or profile.get("sha256") != c.digest({k:v for k,v in profile.items() if k != "sha256"}):
        raise ValueError("Reference profile identity mismatch")
    if (profile["policy"].get("sampling") != workflow.SAMPLING or
            profile["policy"].get("native_profile") != "serialized-native-honest-v3" or
            profile["policy"].get("concurrency") != 1 or profile["policy"].get("threads") != 1):
        raise ValueError("Reference profile has a different measurement policy")
    return profile


def check(profile):
    identity, observations = capture()
    changed = sorted(key for key in set(identity) | set(profile["machine"])
                     if identity.get(key) != profile["machine"].get(key))
    if changed:
        raise ValueError("Reference machine drift: " + ", ".join(changed) +
                         ". Establish a new named profile; keep earlier evidence unchanged.")
    projection.check_reference_memory(profile,observations["usable_ram_bytes"])
    return observations


def producer_inputs():
    # Presentation-only changes can reuse raw measurements. Changes to collectors,
    # validators, orchestration or recipes conservatively require new evidence.
    excluded = {"cli.py", "dashboard.py", "projection.py", "comparison.py", "reference_reports.py"}
    paths = [p for folder in ("crucible_schemes", "evaluation/kemkit", "instruments", "profiles")
             for p in (ROOT / folder).rglob("*") if p.is_file()
             and p.suffix in (".py", ".c", ".h", ".json") and "__pycache__" not in p.parts
             and not (p.parent == ROOT/"crucible_schemes" and p.name in excluded)]
    paths += sorted((ROOT / "scripts").glob("build_*.py"))
    return [{"path":str(p.relative_to(ROOT)), "sha256":sha(p)} for p in sorted(paths)]


def dependency_identity(path, row, backend):
    includes, libraries, _ = workflow.benchmark.dependency_inputs(path, row, backend)
    return {"record_sha256":sha(path) if path else None,
        "libraries":[{"path":str(p.resolve()), "sha256":sha(p)} for p in libraries],
        "headers":[{"path":str(p.resolve()), "inventory":shared_dependencies.inventory(p)} for p in includes]}


def freeze_dependency(path, store):
    """Retain library/header bytes; original provenance remains explicitly separate."""
    record = c.read(path)
    libraries = [Path(x).resolve(strict=True) for x in record.get("libraries", [record["library"]])]
    includes = [Path(x).resolve(strict=True) for x in record.get("includes", [record.get("include", "")])]
    if not includes or any(not p.is_dir() for p in includes): raise ValueError("Dependency headers are missing")
    if sha(record["library"]) != record["library_sha256"]: raise ValueError("Dependency library hash mismatch")
    inventory = {"record_sha256":sha(path), "libraries":[sha(p) for p in libraries],
                 "headers":[shared_dependencies.inventory(p) for p in includes]}
    with serial(store) as root:
        target = root/"dependencies"/c.digest(inventory)
        if target.exists():
            current = [row for row in shared_dependencies.inventory(target) if row["path"] != "inventory.json"]
            if current != c.read(target/"inventory.json")["entries"]:
                raise ValueError("Retained dependency inventory mismatch")
            return {"artifact":str(target/"artifact.json"), "status":"retained"}
        target.mkdir(parents=True)
        (target/"origin.json").write_bytes(Path(path).read_bytes())
        linked = []
        for i, source in enumerate(libraries):
            dest = target/f"library-{i}.a"; shutil.copyfile(source, dest); linked.append(str(dest))
        headers = []
        for i, source in enumerate(includes):
            dest = target/f"include-{i}"; shutil.copytree(source, dest, symlinks=True); headers.append(str(dest))
        # This is an explicit relocation of retained inputs, never a new build.
        relocated = {**record, "library":linked[libraries.index(Path(record["library"]).resolve())],
            "libraries":linked, "include":headers[0], "includes":headers,
            "retention":{"format":"crucible-retained-dependency-v1", "original_record_sha256":inventory["record_sha256"],
                         "original_record":"origin.json", "scope":"Copied library/header bytes; not rebuilt or independently attested."}}
        write(target/"artifact.json", relocated)
        if (sha(target/"origin.json") != inventory["record_sha256"] or
                [sha(Path(p)) for p in linked] != inventory["libraries"] or
                [shared_dependencies.inventory(Path(p)) for p in headers] != inventory["headers"]):
            raise ValueError("Dependency inputs changed during retention; keep the failed directory for inspection")
        write(target/"inventory.json", {"entries":shared_dependencies.inventory(target)})
        return {"artifact":str(target/"artifact.json"), "status":"copied"}


def request(definition, snapshot, row, dependency, profile, producers, mode):
    value = {"format":REQUEST, "definition_sha256":c.digest(definition), "configuration":row,
        "specification_sha256":definition["specification_sha256"], "implementation":snapshot,
        "dependency":dependency, "profile_sha256":profile["sha256"], "producer_sha256":c.digest(producers),
        "memory_mode":mode, "instruments":workflow.instruments(mode), "sampling":workflow.SAMPLING}
    value["sha256"] = c.digest(value)
    return value


def evaluate(scheme, output, *, store, profile_path, release=None, implementation=None,
             configurations=None, parameters=None, dependency=None, dependency_map=None,
             memory_mode="full", rerun_reason=None, progress=None):
    """Measure missing configurations once; reuse original successful observations.

    A failed/interrupted exact request requires an explicit rerun reason. Earlier
    attempts remain in the store and in the batch history, never selected by speed.
    """
    if rerun_reason is not None and (not isinstance(rerun_reason,str) or not rerun_reason.strip() or len(rerun_reason)>1000):
        raise ValueError("A deliberate rerun needs a brief nonempty reason")
    profile = load_profile(profile_path)
    out = Path(output).resolve()
    if out.exists(): raise FileExistsError(out)
    with serial(store) as root, pinned(profile["cpu"]):
        before = check(profile)
        definition = c.construction(scheme, release)
        snapshot = implementations.select(definition, implementation)
        rows, route = workflow.choose(definition, configurations, parameters)
        paths, _ = workflow.dependencies(rows, snapshot, dependency, dependency_map)
        for row in rows:
            path = paths[row["id"]]
            if path is not None:
                durable(path)
                includes, libraries, _ = workflow.benchmark.dependency_inputs(path, row, snapshot["backend"])
                for p in (*includes, *libraries): durable(p)
        producers = producer_inputs()
        requested = [(row, request(definition, snapshot, row,
            dependency_identity(paths[row["id"]], row, snapshot["backend"]), profile, producers, memory_mode)) for row in rows]
        out.mkdir(parents=True)
        state = {"format":BATCH, "started_utc":now(), "status":"running", "profile":profile,
            "before":before, "definition":definition, "implementation":snapshot, "route":route,
            "requests":[r for _,r in requested], "producer_inputs":producers, "entries":[]}
        write(out/"batch.json",state)
        start = time.monotonic_ns()
        for row, wanted in requested:
            key = wanted["sha256"]; entry = root/"measurements"/key; entry.mkdir(parents=True, exist_ok=True)
            index_path = entry/"index.json"
            index = c.read(index_path) if index_path.exists() else {"request":wanted,"attempts":[]}
            if index["request"] != wanted: raise ValueError("Stored request identity mismatch")
            attempts = index["attempts"]
            if attempts and rerun_reason is None and attempts[-1]["status"] not in ("complete","complete-with-unavailable"):
                state["status"]="blocked-by-earlier-attempt"; write(out/"batch.json",state)
                raise ValueError("An earlier attempt failed or was interrupted; inspect it and use --rerun-reason for a new attempt")
            reused = bool(attempts) and rerun_reason is None
            if not reused:
                check(profile)
                if c.digest(producer_inputs()) != c.digest(producers): raise ValueError("Measurement producer changed during the batch")
                attempt = {"directory":f"attempt-{len(attempts)+1:04d}","started_utc":now(),"status":"running",
                           "rerun_reason":rerun_reason}
                attempts.append(attempt); write(index_path,index)
                try:
                    result = workflow.evaluate(scheme,entry/attempt["directory"],release=definition["release"],
                        implementation=snapshot["id"],parameters=[row["parameters"]],dependency=paths[row["id"]],memory_mode=memory_mode)
                    after = check(profile)
                    current = request(c.construction(scheme,definition["release"]),
                        implementations.select(definition,snapshot["id"]),row,
                        dependency_identity(paths[row["id"]],row,snapshot["backend"]),profile,producer_inputs(),memory_mode)
                    if current != wanted: raise ValueError("Measurement inputs changed during collection")
                    attempt.update(status=result["status"],finished_utc=now(),after=after,
                        manifest_sha256=sha(entry/attempt["directory"]/"manifest.json"))
                except BaseException as error:
                    attempt.update(status="interrupted" if isinstance(error,(KeyboardInterrupt,SystemExit)) else "failed",
                                   finished_utc=now(),error_type=type(error).__name__)
                    write(index_path,index); state["status"]="interrupted"; write(out/"batch.json",state)
                    raise
                write(index_path,index)
            attempt = attempts[-1]
            source = entry/attempt["directory"]
            if sha(source/"manifest.json") != attempt["manifest_sha256"]:
                raise ValueError("Stored manifest differs from the completed attempt")
            # Rebuild validates all original inventory and numeric receipts. It
            # runs no scheme code and preserves original samples and timestamps.
            workflow.rebuild(source,out/"runs"/row["id"])
            state["entries"].append({"configuration":row["id"], "request_sha256":key,
                "reused":reused,"selected_attempt":len(attempts),"history":attempts,
                "source_manifest_sha256":attempt["manifest_sha256"],"bundle":f"runs/{row['id']}"})
            write(out/"batch.json",state)
            if progress: progress(state["entries"][-1])
        state.update(status="incomplete" if any(x["history"][-1]["status"]=="incomplete" for x in state["entries"]) else "complete",
                     finished_utc=now(),elapsed_ns=time.monotonic_ns()-start,after=check(profile))
        write(out/"batch.json",state)
        return render(out)
