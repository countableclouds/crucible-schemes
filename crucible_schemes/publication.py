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
SHARED_PREFIXES = ("crucible_schemes/", "evaluation/kemkit/", "evaluation/protocolkit/", "instruments/", "website/")
SHARED_FILES = {".github/workflows/publish-resources.yml", "scripts/evaluate_on_ci.py", "scripts/publish_resources.py",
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
                       "fingerprint": c.digest({"binding": binding, "producer": producer})})
    return result


def changed_jobs(base=None, only=None):
    current = jobs()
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


def package(bundle, output, *, key, commit, run_id, run_attempt, audit=True):
    entries = [x for x in registry() if x["website_scheme"] + "@" + x["website_version"] == key]
    if len(entries) != 1:
        raise ValueError("Publication needs exactly one approved website binding")
    binding = resolve(entries[0])
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or any(not re.fullmatch(r"[1-9][0-9]{0,18}", str(x)) for x in (run_id, run_attempt)):
        raise ValueError("Publication needs a source commit and positive GitHub run identity")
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
        expected = [x["configuration"] for x in binding["profiles"]]
        if (plan["scheme"] != binding["scheme"] or plan["release"] != binding["release"]
                or plan["definition_sha256"] != binding["definition_sha256"]
                or c.digest(plan["implementation"]) != binding["implementation"]["sha256"]
                or [x["id"] for x in plan["configurations"]] != expected
                or outcomes["status"] != "complete"
                or any(row[k]["status"] != "measured" for row in outcomes["outcomes"] for k in ("native", "rss", "stack", "massif"))):
            raise ValueError("Only complete full-memory measurements of the approved route can become the main website report")
        manifest = c.read(source / "manifest.json")
        publication = {"format": FORMAT, "binding": binding,
                       "source": {"repository": REPOSITORY, "repository_id": REPOSITORY_ID,
                                  "commit": commit, "run_id": str(run_id), "run_attempt": str(run_attempt)},
                       "evaluation_manifest_sha256": workflow.sha(source / "manifest.json"),
                       "resources_sha256": workflow.sha(source / "resources.json")}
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
