"""Reviewed website bindings and portable, data-only resource publications.

The clean publication job audits receipts; it never executes submitted adapters.
Approval is the review/merge of publication/registry.json on the trusted branch.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from . import catalogue as c, implementations, workflow

FORMAT = "crucible-website-publication-v1"
REGISTRY = "crucible-website-bindings-v1"
PROFILE_FIELDS = ("parameters", "parameter_bits", "distribution", "algorithms", "encoding", "kdf")
REPOSITORY = "countableclouds/crucible-schemes"
REPOSITORY_ID = "1435154180"
MAX_UPLOAD = 128 * 1024 * 1024
MAX_EXPANDED = 192 * 1024 * 1024
SHARED_PREFIXES = ("crucible_schemes/", "evaluation/kemkit/", "evaluation/protocolkit/", "instruments/", "profiles/", "website/")
SHARED_FILES = {".github/workflows/publish-resources.yml", "scripts/evaluate_on_ci.py", "scripts/publish_resources.py",
                "scripts/prepare_shared_dependencies.py",
                "scripts/build_openssl.py", "scripts/build_liboqs.py", "scripts/check_liboqs.py",
                "scripts/build_frodo_research.py", "scripts/build_code_research.py", "scripts/build_sntrup_research.py"}


def registry(root=c.ROOT):
    value = c.read(root / "publication/registry.json")
    if set(value) != {"format", "bindings"} or value["format"] != REGISTRY or not isinstance(value["bindings"], list):
        raise ValueError("Invalid website publication registry")
    seen = set()
    for entry in value["bindings"]:
        if set(entry) != {"scheme", "release", "website_scheme", "website_version", "implementation", "profiles"}:
            raise ValueError("Invalid website binding fields")
        for key in ("scheme", "release", "website_scheme", "website_version", "implementation"):
            c.slug(entry[key])
        identity = entry["website_scheme"], entry["website_version"]
        if identity in seen:
            raise ValueError("One main implementation per website construction release")
        seen.add(identity)
        if not isinstance(entry["profiles"], list) or not entry["profiles"]:
            raise ValueError("A binding needs explicit website profile mappings")
        profile_ids, configurations = set(), set()
        for row in entry["profiles"]:
            if set(row) != {"profile_id", "configuration", "protocol_sha256"}:
                raise ValueError("Invalid website profile mapping")
            c.slug(row["profile_id"])
            for key in ("configuration", "protocol_sha256"):
                if not isinstance(row[key], str) or not implementations.SHA.fullmatch(row[key]):
                    raise ValueError("Invalid website profile identity")
            if row["profile_id"] in profile_ids or row["configuration"] in configurations:
                raise ValueError("Duplicate website profile mapping")
            profile_ids.add(row["profile_id"]); configurations.add(row["configuration"])
    return value["bindings"]


def resolve(entry):
    definition = c.construction(entry["scheme"], entry["release"])
    snapshot = implementations.select(definition, entry["implementation"])
    rows, _ = workflow.choose(definition)
    if [x["configuration"] for x in entry["profiles"]] != [x["id"] for x in rows]:
        raise ValueError("Website mapping must cover the complete declared stage route in order")
    for row in rows:
        implementations.select(definition, snapshot["id"], configuration=row["id"])
    return {"scheme_id": entry["website_scheme"], "version": entry["website_version"],
            "scheme": entry["scheme"], "release": entry["release"],
            "definition_sha256": c.digest(definition),
            "specification_sha256": definition["specification_sha256"],
            "implementation": {"id": snapshot["id"], "sha256": c.digest(snapshot)},
            "profiles": entry["profiles"]}


def inputs():
    """Changes to code, measurement policy or dependency recipes require new runs."""
    paths = [p for folder in SHARED_PREFIXES
             for p in (c.ROOT / folder).rglob("*") if p.is_file()
             and p.suffix in {".py", ".c", ".h", ".json", ".html"}
             and "__pycache__" not in p.parts]
    paths.extend(c.ROOT / name for name in SHARED_FILES)
    return [{"path": p.relative_to(c.ROOT).as_posix(), "sha256": workflow.sha(p)} for p in sorted(paths)]


def jobs():
    producer = c.digest(inputs())
    result = []
    for entry in registry():
        binding = resolve(entry)
        result.append({"key": entry["website_scheme"] + "@" + entry["website_version"],
                       "scheme": entry["scheme"], "release": entry["release"],
                       "implementation": entry["implementation"],
                       "producer_sha256": producer,
                       "fingerprint": c.digest({"binding": binding, "producer": producer})})
    return result


def source_identity(commit, run_id, run_attempt):
    if (not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or any(not re.fullmatch(r"[1-9][0-9]{0,17}", str(x)) for x in (run_id, run_attempt))
            or int(run_attempt) > 1_000_000):
        raise ValueError("Publication needs an exact source commit and GitHub run identity")
    return {"repository": REPOSITORY, "repository_id": REPOSITORY_ID, "commit": commit,
            "run_id": str(run_id), "run_attempt": str(run_attempt)}


def desired(source):
    producer = c.digest(inputs())
    bindings = [resolve(entry) for entry in registry()]
    return {"format": "crucible-resource-desired-v1", "source": source, "bindings": [
        {"binding": binding, "producer_sha256": producer,
         "fingerprint": c.digest({"binding": binding, "producer": producer})} for binding in bindings]}


def activated_jobs(selected, snapshot, receipt):
    """Only the matching current server snapshot can authorize selected work."""
    if receipt.get("current") is not True or not implementations.SHA.fullmatch(receipt.get("snapshot_id", "")):
        raise ValueError("Desired snapshot was superseded; no jobs were queued")
    expected = {row["binding"]["scheme_id"] + "@" + row["binding"]["version"]: row for row in snapshot["bindings"]}
    actual = {}
    for row in receipt["bindings"]:
        if set(row) != {"scheme_id", "version", "activation_id", "fingerprint", "producer_sha256"}:
            raise ValueError("Invalid desired binding receipt")
        key = row["scheme_id"] + "@" + row["version"]
        if key in actual or key not in expected or not implementations.SHA.fullmatch(row["activation_id"]):
            raise ValueError("Unknown or duplicate desired binding receipt")
        if any(row[field] != expected[key][field] for field in ("fingerprint", "producer_sha256")):
            raise ValueError("Server desired binding differs from selected inputs")
        actual[key] = {field: row[field] for field in ("activation_id", "fingerprint", "producer_sha256")}
    if set(actual) != set(expected):
        raise ValueError("Desired receipt omits approved bindings")
    return [{**job, "expected": actual[job["key"]]} for job in selected]


def checked_expected(binding, expected):
    if type(expected) is not dict or set(expected) != {"activation_id", "fingerprint", "producer_sha256"}:
        raise ValueError("Published reports require the exact desired activation")
    if any(not isinstance(value, str) or not implementations.SHA.fullmatch(value) for value in expected.values()):
        raise ValueError("Invalid desired activation identity")
    producer = c.digest(inputs())
    if expected["producer_sha256"] != producer or expected["fingerprint"] != c.digest({"binding": binding, "producer": producer}):
        raise ValueError("Measurement inputs differ from the desired activation")
    return expected


def changed_jobs(base=None, only=None):
    current = jobs()
    # Workflow dispatch may replace a blank input with its safe default.
    # Reserve an explicit selector for the complete approved catalogue.
    if only == "all":
        return current
    if only:
        selected = [x for x in current if x["key"] == only or x["scheme"] == only]
        if not selected:
            raise ValueError("No approved website binding matches that selection")
        return selected
    if not base or base == "0" * 40:
        return current
    if not re.fullmatch(r"[0-9a-f]{40}", base):
        raise ValueError("Invalid comparison commit")
    # Inspect old data through git, not by running old repository code.
    names = subprocess.check_output(["git", "diff", "--name-only", base, "HEAD"], cwd=c.ROOT, text=True).splitlines()
    relevant = [n for n in names if (n.startswith(("publication/", "schemes/", "implementations/", "evaluation/examples/", *SHARED_PREFIXES)) or n in SHARED_FILES)
                and not n.endswith(".md")]
    if not relevant:
        return []
    try:
        previous = json.loads(subprocess.check_output(["git", "show", base + ":publication/registry.json"], cwd=c.ROOT, stderr=subprocess.DEVNULL))["bindings"]
    except (subprocess.CalledProcessError, KeyError):
        return current
    old = {(x["website_scheme"], x["website_version"]): x for x in previous}
    shared = any(n.startswith(SHARED_PREFIXES) or n in SHARED_FILES for n in relevant)
    selected = []
    for entry, job in zip(registry(), current):
        folder = f"schemes/{entry['scheme']}/constructions/{entry['release']}/"
        snapshot = implementations.select(c.construction(entry["scheme"], entry["release"]), entry["implementation"])
        sources = {x["path"] for x in snapshot["source_inventory"]}
        if shared or entry != old.get((entry["website_scheme"], entry["website_version"])) or any(n.startswith(folder) or n in sources for n in relevant):
            selected.append(job)
    return selected


def check_archive_limits(path):
    """Match the receiver's bounded publication envelope before requesting OIDC."""
    if not 0 < Path(path).stat().st_size <= MAX_UPLOAD:
        raise ValueError("Publication exceeds the website's 128 MiB compressed limit")
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if not 0 < len(members) <= 15000 or sum(row.file_size for row in members) > MAX_EXPANDED:
            raise ValueError("Publication exceeds the website's 192 MiB expanded or 15000-file limit")


def package(bundle, output, *, key, commit, run_id, run_attempt, audit=True, expected=None):
    entries = [x for x in registry() if x["website_scheme"] + "@" + x["website_version"] == key]
    if len(entries) != 1:
        raise ValueError("Publication needs exactly one approved website binding")
    binding = resolve(entries[0])
    source_identity_value = source_identity(commit, run_id, run_attempt)
    if expected is not None:
        checked_expected(binding, expected)
    output = Path(output)
    if output.exists():
        raise ValueError("Publication output already exists")
    with tempfile.TemporaryDirectory(prefix="crucible-publication-") as temporary:
        source = Path(bundle).resolve()
        if audit:
            audited = Path(temporary) / "audited"
            workflow.rebuild(source, audited)
            source = audited
        plan, outcomes = c.read(source / "plan.json"), c.read(source / "workflow.json")
        expected_ids = [x["configuration"] for x in binding["profiles"]]
        if (plan["scheme"] != binding["scheme"] or plan["release"] != binding["release"]
                or plan["definition_sha256"] != binding["definition_sha256"]
                or c.digest(plan["implementation"]) != binding["implementation"]["sha256"]
                or [x["id"] for x in plan["configurations"]] != expected_ids
                or outcomes["status"] != "complete"
                or any(row[k]["status"] != "measured" for row in outcomes["outcomes"] for k in ("native", "rss", "stack", "massif"))):
            raise ValueError("Only complete full-memory measurements of the approved route can become the main website report")
        manifest = c.read(source / "manifest.json")
        publication = {"format": FORMAT, "binding": binding,
                       "source": source_identity_value,
                       "evaluation_manifest_sha256": workflow.sha(source / "manifest.json"),
                       "resources_sha256": workflow.sha(source / "resources.json")}
        if expected is not None:
            publication.update(format="crucible-website-publication-v2", expected=expected, outcome="complete")
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            def add(name, raw):
                info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, raw)
            add("publication.json", c.canonical(publication))
            for name in ["manifest.json", *[x["path"] for x in manifest["files"]]]:
                add("bundle/" + name, c.local_file(source, name).read_bytes())
        check_archive_limits(output)
    return {"artifact": str(output), "sha256": workflow.sha(output), "binding": key}


REASONS = {"scheduled", "measurement_failed", "measurement_timeout", "measurement_cancelled",
           "measurement_incomplete", "artifact_unavailable", "archive_audit_failed", "archive_capacity",
           "publication_failed"}
CONCLUSIONS = {"success", "failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", "stale"}
PARTIAL_SUFFIXES = {".json", ".gz", ".txt", ".log", ".md", ".c", ".h", ".py", ".html", ".massif"}


def event(key, expected, source, phase, reason):
    entries = [entry for entry in registry() if entry["website_scheme"] + "@" + entry["website_version"] == key]
    if len(entries) != 1 or phase not in {"queued", "failed", "cancelled", "timed_out"} or reason not in REASONS:
        raise ValueError("Invalid resource execution event")
    binding = resolve(entries[0]); checked_expected(binding, expected)
    return {"format": "crucible-resource-event-v1", "source": source, "scheme_id": binding["scheme_id"],
            "version": binding["version"], "expected": expected, "phase": phase, "reason": reason}


def checked_job(job, key, source):
    if (type(job) is not dict or set(job) != {"id", "name", "run_id", "run_attempt", "status", "conclusion"}
            or not re.fullmatch(r"[1-9][0-9]{0,17}", job.get("id", ""))
            or job["name"] != "Measure " + key or job["status"] != "completed"
            or job["conclusion"] not in CONCLUSIONS
            or any(job[field] != source[field] for field in ("run_id", "run_attempt"))):
        raise ValueError("Failure evidence must identify this exact completed measurement job")


def package_failure(bundle, output, *, key, source, expected, job, outcome, reason):
    """Retain incomplete data as inert evidence, never as eligible graph values."""
    entries = [entry for entry in registry() if entry["website_scheme"] + "@" + entry["website_version"] == key]
    if len(entries) != 1 or outcome not in {"incomplete", "failed", "cancelled", "timed_out"} or reason not in REASONS:
        raise ValueError("Invalid failed publication")
    if source != source_identity(source["commit"], source["run_id"], source["run_attempt"]):
        raise ValueError("Failure report names another repository")
    binding = resolve(entries[0]); checked_expected(binding, expected); checked_job(job, key, source)
    conclusion = job["conclusion"]
    if ((outcome in {"timed_out", "cancelled"} and conclusion != outcome)
            or (outcome == "incomplete" and conclusion != "failure")
            or (outcome == "failed" and conclusion in {"timed_out", "cancelled"})
            or (conclusion == "success" and reason not in {"artifact_unavailable", "archive_audit_failed", "archive_capacity"})):
        raise ValueError("Failure outcome differs from the observed job conclusion")
    output, bundle = Path(output), Path(bundle)
    if output.exists(): raise ValueError("Publication output already exists")
    files, total, capacity = [], 0, False
    if bundle.is_dir() and not bundle.is_symlink():
        for path in sorted(bundle.rglob("*")):
            if path.is_symlink(): raise ValueError("Partial evidence contains a symlink")
            relative = path.relative_to(bundle)
            if "build" in relative.parts or not path.is_file() or path.suffix not in PARTIAL_SUFFIXES:
                continue
            name = relative.as_posix()
            if len(name) > 300 or "\\" in name: raise ValueError("Invalid partial evidence path")
            c.local_file(bundle, name)
            size = path.stat().st_size; total += size
            if len(files) >= 14998 or total > MAX_EXPANDED - 2 * 1024 * 1024:
                capacity = True; files = []; break
            files.append({"path": name, "sha256": workflow.sha(path), "bytes": size})
    partial_status = "omitted_capacity" if capacity else "retained" if files else "unavailable"
    failure = {"format": "crucible-resource-failure-v1", "reason": reason, "measurement_job": job,
               "partial_status": partial_status, "files": files}
    publication = {"format": "crucible-website-publication-v2", "binding": binding, "source": source,
                   "expected": expected, "outcome": outcome}
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="crucible-failure-publication-") as directory:
        temporary = Path(directory) / "publication.zip"
        def write_archive():
            failure_raw = c.canonical(failure)
            publication["failure_sha256"] = hashlib.sha256(failure_raw).hexdigest()
            with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                def add(name, raw):
                    info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o100644 << 16; archive.writestr(info, raw)
                add("publication.json", c.canonical(publication)); add("failure.json", failure_raw)
                for row in failure["files"]:
                    raw = c.local_file(bundle, row["path"]).read_bytes()
                    if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
                        raise ValueError("Partial evidence changed while packaging")
                    add("partial/" + row["path"], raw)
        write_archive()
        try:
            check_archive_limits(temporary)
        except ValueError:
            failure.update(partial_status="omitted_capacity", files=[])
            write_archive(); check_archive_limits(temporary)
        with output.open("xb") as destination, temporary.open("rb") as source_file:
            import shutil
            shutil.copyfileobj(source_file, destination)
    return {"artifact": str(output), "sha256": workflow.sha(output), "binding": key,
            "outcome": outcome, "partial_status": failure["partial_status"]}
