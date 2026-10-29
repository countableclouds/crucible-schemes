"""Run-scoped dependency handoff; never a persistent cache or measurement reuse.

The trusted preparation job's archive digest is supplied out of band through job
outputs. The manifest alone does not authenticate an artifact. Receipts retain
their original absolute paths; consumers must restore at precisely that root.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import tarfile

from . import catalogue as c, publication

FORMAT = "crucible-run-dependency-v1"
BUILD_ENVIRONMENT = ("CC", "CXX", "AR", "RANLIB", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS",
    "CMAKE_PREFIX_PATH", "CMAKE_TOOLCHAIN_FILE", "CMAKE_GENERATOR", "CPATH", "LIBRARY_PATH", "SDKROOT")
RECIPES = {
    "openssl": {"builder": "build_openssl.py", "directory": "openssl",
        "url": "https://github.com/openssl/openssl/releases/download/openssl-3.6.3/openssl-3.6.3.tar.gz",
        "archive_sha256": "243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1"},
    "liboqs": {"builder": "build_liboqs.py", "directory": "oqs",
        "url": "https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/5a1a854b0dc9f2141bdc771c555ee60c37950183",
        "archive_sha256": "83c6e6cff490638312e1e20ed5de593fb5d7bfab162235f6238f519d6a1feafb"},
}


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def required(scheme, kind):
    if kind in ("dhkem-x25519", "ec-research", "module-research", "rsa-research", "dh-research") or (scheme == "sntrup" and kind == "native"):
        return "openssl"
    if kind in ("oqs", "frodo-research", "code-research"):
        return "liboqs"
    return None


def selections(rows):
    """Share only dependencies that have at least two actual consumers."""
    from collections import Counter
    from . import implementations
    names = []
    for row in rows:
        definition = c.construction(row["scheme"], row["release"])
        selected = implementations.select(definition, row.get("implementation") or None)
        names.append(required(row["scheme"], selected["backend"]["kind"]))
    counts = Counter(names)
    return [{**row, "shared_dependency": name if name and counts[name] >= 2 else ""}
            for row, name in zip(rows, names)]


def identity():
    source = publication.source_identity(os.environ.get("GITHUB_SHA"), os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT"))
    if os.environ.get("GITHUB_REPOSITORY") != publication.REPOSITORY:
        raise ValueError("Shared dependencies require the expected repository")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=c.ROOT, text=True).strip()
    if source["commit"] != head:
        raise ValueError("Shared dependency source differs from the checked-out commit")
    return {**source, "producer_sha256": c.digest(publication.inputs())}


def destination(source):
    temporary = Path(os.environ["RUNNER_TEMP"])
    if not temporary.is_absolute() or temporary.is_symlink():
        raise ValueError("Shared dependencies require an absolute runner temporary directory")
    return temporary.resolve() / "crucible-run-dependencies" / source["run_id"] / source["run_attempt"]


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


def inventory(root):
    """All restored bytes, modes and safe links, including generated headers/KATs."""
    root = Path(root).resolve()
    result = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        row = {"path": path.relative_to(root).as_posix(), "mode": stat.S_IMODE(info.st_mode)}
        if path.is_symlink():
            target = os.readlink(path)
            if Path(target).is_absolute() or not path.resolve().is_relative_to(root):
                raise ValueError("Dependency link escapes its restored root")
            row.update(kind="symlink", target=target)
        elif path.is_file():
            row.update(kind="file", size=info.st_size, sha256=sha(path))
        elif path.is_dir():
            row.update(kind="directory")
        else:
            raise ValueError("Unsupported dependency file type")
        result.append(row)
    return result


def compatibility():
    """Strict runner image/toolchain/ABI closure, not just a version string.

    CPU model and kernel are recorded separately: generic dependency builds can
    run on different hosted CPUs. Image, libc, installed package versions, target
    macros, tools and public compiler/system headers must agree exactly.
    """
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ValueError("Shared dependency handoff currently supports Linux x86_64 only")
    if any(os.environ.get(key) for key in BUILD_ENVIRONMENT):
        raise ValueError("Shared generic builds do not accept compiler/flag/toolchain environment overrides")
    tools = {}
    for name in ("cc", "clang", "ar", "ranlib", "ld", "cmake", "make", "perl"):
        path = Path(shutil.which(name) or "/missing-tool").resolve(strict=True)
        tools[name] = {"path": str(path), "sha256": sha(path), "version": command(name, "--version" if name != "perl" else "-v")}
    resource = Path(command("cc", "-print-resource-dir")) / "include"
    # Hash regular header bytes and symlink targets without storing every system
    # header in each report; dependency source/generated headers are fully listed.
    def headers(root):
        rows = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                rows.append((str(path.relative_to(root)), "link", os.readlink(path), sha(path) if path.is_file() else None))
            elif path.is_file():
                rows.append((str(path.relative_to(root)), sha(path)))
        return c.digest(rows)
    return {"system": platform.system(), "machine": platform.machine(),
        "image_os": os.environ.get("ImageOS"), "image_version": os.environ.get("ImageVersion"),
        "os_release_sha256": sha(Path("/etc/os-release")),
        "libc": command("ldd", "--version"), "tools": tools,
        "target": command("cc", "-dumpmachine"),
        "macros": command("cc", "-dM", "-E", "-x", "c", "/dev/null"),
        "packages_sha256": c.digest(command("dpkg-query", "-W", "-f=${Package}=${Version}\n").splitlines()),
        "system_headers_sha256": headers(Path("/usr/include")),
        "compiler_headers_sha256": headers(resource),
        "build_environment": {key: os.environ.get(key) for key in BUILD_ENVIRONMENT}}


def validate_record(root, name):
    recipe = RECIPES[name]
    record = c.read(root / "artifact.json")
    if record.get("format") != "crucible-dependency-build-v1" or record.get("source_archive_sha256") != recipe["archive_sha256"] or record.get("source_url") != recipe["url"] or record.get("builder_sha256") != sha(c.ROOT / "scripts" / recipe["builder"]):
        raise ValueError("Dependency source or builder differs from its reviewed recipe")
    if name == "liboqs":
        cache = (root / "build/CMakeCache.txt").read_text()
        if not all(re.search(r"^" + key + r":[A-Z_]+=" + value + r"$", cache, re.M) for key, value in (("OQS_OPT_TARGET", "generic"), ("OQS_DIST_BUILD", "OFF"))):
            raise ValueError("Shared liboqs must use the reviewed generic CPU target")
    elif record.get("commands", [[]])[0][2:3] != ["linux-x86_64"]:
        raise ValueError("Shared OpenSSL must use the reviewed Linux x86_64 target")
    library = Path(record["library"])
    if not library.is_absolute() or not library.resolve().is_relative_to(root.resolve()) or sha(library) != record["library_sha256"]:
        raise ValueError("Dependency library differs from its receipt")
    for include in record.get("includes", [record["include"]]):
        path = Path(include)
        if not path.is_absolute() or not path.is_dir() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Dependency include root differs from its receipt")
    return record


def pack(root, output, name, source, abi, timings):
    root = Path(root).resolve()
    record = validate_record(root, name)
    manifest = {"format": FORMAT, "dependency": name, "source": source, "absolute_root": str(root),
        "compatibility": abi, "build_host": {"platform": platform.platform(), "processor": platform.processor()},
        "recipe": RECIPES[name], "artifact_sha256": sha(root / "artifact.json"),
        "library_sha256": record["library_sha256"], "inventory": inventory(root), "preparation_timings": timings}
    raw = c.canonical(manifest)
    import io
    with tarfile.open(output, "x:gz", compresslevel=1) as archive:
        info = tarfile.TarInfo("manifest.json");info.size = len(raw);info.mode = 0o644
        archive.addfile(info, io.BytesIO(raw))
        for row in manifest["inventory"]:
            archive.add(root / row["path"], arcname="tree/" + row["path"], recursive=False)
    return sha(output)


def restore(archive_path, expected_sha256, name, source, abi, base):
    """Verify before extraction/execution; refuse fallback or overwritten roots."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256 or "") or sha(archive_path) != expected_sha256:
        raise ValueError("Shared dependency archive differs from the preparation job digest")
    target = Path(base) / RECIPES[name]["directory"]
    if target.exists() or target.is_symlink():
        raise ValueError("Shared dependency destination must be new")
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        names = [row.name for row in members]
        if len(names) != len(set(names)) or names.count("manifest.json") != 1 or len(members) > 100_000 or sum(row.size for row in members) > 4 * 1024**3:
            raise ValueError("Invalid shared dependency archive inventory")
        manifest_info = archive.getmember("manifest.json")
        if not manifest_info.isfile() or manifest_info.size > 32 * 1024**2:
            raise ValueError("Invalid shared dependency manifest")
        manifest = json.load(archive.extractfile(manifest_info))
        if (manifest.get("format") != FORMAT or manifest.get("dependency") != name or manifest.get("source") != source
                or manifest.get("compatibility") != abi or manifest.get("recipe") != RECIPES[name]
                or manifest.get("absolute_root") != str(target.resolve())):
            raise ValueError("Shared dependency source/run/ABI/absolute path mismatch")
        expected = {"tree/" + row["path"]: row for row in manifest["inventory"]}
        if len(expected) != len(manifest["inventory"]) or set(names) != {"manifest.json", *expected}:
            raise ValueError("Shared dependency manifest and archive disagree")
        # Validate every member before writing anything. No hard links, special
        # files, absolute names, traversal, or files underneath symlinks.
        links = {path for path, row in expected.items() if row["kind"] == "symlink"}
        for info in members:
            if info.name == "manifest.json":continue
            path = PurePosixPath(info.name)
            if path.is_absolute() or ".." in path.parts or any(str(parent) in links for parent in path.parents):
                raise ValueError("Unsafe dependency archive path")
            row = expected[info.name]
            kind = "file" if info.isfile() else "directory" if info.isdir() else "symlink" if info.issym() else None
            if kind != row["kind"] or info.mode != row["mode"] or (kind == "file" and info.size != row["size"]):
                raise ValueError("Dependency archive metadata differs")
            if kind == "symlink":
                resolved = target / str(PurePosixPath(*path.parts[1:]))
                if info.linkname != row["target"] or Path(info.linkname).is_absolute() or not (resolved.parent / info.linkname).resolve().is_relative_to(target.resolve()):
                    raise ValueError("Unsafe dependency archive link")
        target.mkdir(parents=True)
        for info in members:
            if info.name == "manifest.json":continue
            path = target / str(PurePosixPath(*PurePosixPath(info.name).parts[1:]))
            path.parent.mkdir(parents=True, exist_ok=True)
            if info.isdir():path.mkdir(exist_ok=True)
            elif info.issym():path.symlink_to(info.linkname)
            else:
                with path.open("xb") as stream:shutil.copyfileobj(archive.extractfile(info), stream)
            if not info.issym():path.chmod(info.mode)
    if inventory(target) != manifest["inventory"]:
        raise ValueError("Restored dependency inventory differs (file/header/library/executable)")
    record = validate_record(target, name)
    if sha(target / "artifact.json") != manifest["artifact_sha256"] or record["library_sha256"] != manifest["library_sha256"]:
        raise ValueError("Restored dependency receipt differs")
    return target, manifest
