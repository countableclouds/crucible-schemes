"""Selectable implementation revisions, independently of construction identities.

Reading a descriptor does not execute its code. Archived packages carry their
descriptor and source hashes so later changes to defaults cannot reinterpret runs.
"""
import hashlib
import json
from pathlib import Path
import re
from . import catalogue as c

FORMAT = "crucible-implementation-v1"
REGISTRY = "crucible-implementation-registry-v1"
SHA = re.compile(r"[0-9a-f]{64}\Z")


def base(definition, root):
    return root / f"schemes/{c.slug(definition['scheme'])}/constructions/{c.slug(definition['release'])}"


def source_paths(backend):
    required = {"status", "kind", "adapter", "label", "dependency"}
    optional = {"sources", "algorithm", "source_module", "parameter_encoding", "compiled_parameters"}
    if not isinstance(backend, dict) or required - backend.keys() or backend.keys() - required - optional:
        raise ValueError("Invalid implementation backend fields")
    if backend["status"] != "native-adapter":
        raise ValueError("Implementation needs a native adapter")
    if backend["kind"] not in {"native", "oqs", "dhkem-x25519", "ec-research", "frodo-research", "module-research", "rsa-research", "dh-research", "code-research"}:
        raise ValueError("Unsupported implementation interface")
    if any(not isinstance(backend[k], str) or not backend[k].strip() for k in ("label", "dependency")):
        raise ValueError("Implementation label and dependency description are required")
    sources = backend.get("sources", [])
    if not isinstance(sources, list) or len(sources) > 64:
        raise ValueError("Invalid helper source list")
    paths = [backend["adapter"], *sources]
    for path in paths:
        if not isinstance(path, str) or not path or "\\" in path or Path(path).is_absolute() or str(Path(path)) != path or any(x in (".", "..") for x in Path(path).parts):
            raise ValueError("Invalid implementation source path")
    names = ["adapter.c", *[Path(x).name for x in sources]]
    if len(set(paths)) != len(paths) or len(set(names)) != len(names):
        raise ValueError("Duplicated implementation source or helper basename")
    if any(x in {"scheme.json", "specification.txt", "implementation.json", "protocol.json"} for x in names):
        raise ValueError("Helper source collides with package metadata")
    return paths


def describe(definition, identifier, backend, inventory, configurations=None):
    return {"format": FORMAT, "id": c.slug(identifier), "scheme": definition["scheme"],
            "release": definition["release"], "specification_sha256": definition["specification_sha256"],
            "backend": backend, "source_inventory": sorted(inventory, key=lambda x: x["path"]),
            "configurations": configurations}


def validate(snapshot, definition, root=None, check_sources=False):
    required = {"format", "id", "scheme", "release", "specification_sha256", "backend", "source_inventory", "configurations"}
    if not isinstance(snapshot, dict) or set(snapshot) != required or snapshot["format"] != FORMAT:
        raise ValueError("Invalid implementation descriptor")
    c.slug(snapshot["id"])
    if any(snapshot[k] != definition[k] for k in ("scheme", "release", "specification_sha256")):
        raise ValueError("Implementation belongs to a different construction")
    expected = sorted(source_paths(snapshot["backend"]))
    inventory = snapshot["source_inventory"]
    if not isinstance(inventory, list) or any(not isinstance(x, dict) for x in inventory) or [x.get("path") for x in inventory] != expected:
        raise ValueError("Implementation source inventory mismatch")
    for entry in inventory:
        if set(entry) != {"path", "sha256"} or not isinstance(entry["sha256"], str) or not SHA.fullmatch(entry["sha256"]):
            raise ValueError("Invalid implementation source identity")
        if check_sources:
            path = c.local_file(root or c.ROOT, entry["path"])
            if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
                raise ValueError("Implementation source changed; register a new revision")
    configs = snapshot["configurations"]
    if configs is not None and (not isinstance(configs, list) or not configs or any(not isinstance(x, str) or not SHA.fullmatch(x) for x in configs) or len(set(configs)) != len(configs)):
        raise ValueError("Invalid supported configuration list")
    return snapshot


def registry(definition, root=None, check_sources=True):
    root = root or c.ROOT
    path = base(definition, root) / "implementations.json"
    if not path.is_file():
        raise ValueError("No implementation registry; register an implementation first")
    index = c.read(path)
    if set(index) != {"format", "default", "implementations"} or index["format"] != REGISTRY or not isinstance(index["implementations"], list):
        raise ValueError("Invalid implementation registry")
    snapshots = {}
    for row in index["implementations"]:
        if set(row) != {"id", "manifest", "sha256"} or row["id"] in snapshots:
            raise ValueError("Duplicate or invalid implementation registry entry")
        snapshot = c.read(c.local_file(path.parent, row["manifest"]))
        validate(snapshot, definition, root, check_sources)
        if snapshot["id"] != row["id"] or c.digest(snapshot) != row["sha256"]:
            raise ValueError("Implementation registry identity mismatch")
        snapshots[row["id"]] = snapshot
    if (snapshots and index["default"] not in snapshots) or (not snapshots and index["default"] is not None):
        raise ValueError("Unknown default implementation")
    return index, snapshots


def select(definition, identifier=None, *, configuration=None, root=None):
    index, snapshots = registry(definition, root, check_sources=False)
    selected = identifier or index["default"]
    if selected not in snapshots:
        raise ValueError("Unknown implementation")
    snapshot = snapshots[selected]
    validate(snapshot, definition, root, check_sources=True)
    if configuration is not None and snapshot["configurations"] is not None and configuration not in snapshot["configurations"]:
        raise ValueError("Implementation does not support this configuration")
    return snapshot


def register(definition, identifier, backend, *, make_default=False, root=None, configurations=None):
    root = root or c.ROOT
    folder = base(definition, root)
    path = folder / "implementations.json"
    if path.exists():
        index, _ = registry(definition, root, check_sources=False)
    else:
        index = {"format": REGISTRY, "default": None, "implementations": []}
    c.slug(identifier)
    if any(row["id"] == identifier for row in index["implementations"]):
        raise ValueError("Implementation ID already exists; use a new revision ID")
    inventory = [{"path": name, "sha256": hashlib.sha256(c.local_file(root, name).read_bytes()).hexdigest()} for name in source_paths(backend)]
    snapshot = describe(definition, identifier, backend, inventory, configurations)
    validate(snapshot, definition, root, True)
    target = folder / "implementations" / (identifier + ".json")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x") as output:
        output.write(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    index["implementations"].append({"id": identifier, "manifest": str(target.relative_to(folder)), "sha256": c.digest(snapshot)})
    if index["default"] is None or make_default:
        index["default"] = identifier
    path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    return {"id": identifier, "sha256": c.digest(snapshot), "manifest": str(target), "default": index["default"]}


def archived(package, specification, definition):
    """Validate the selected revision without consulting today's registry/default."""
    reference = specification.get("implementation")
    if reference is not None:
        if set(reference) != {"id", "sha256", "manifest"} or reference["manifest"] != "implementation.json":
            raise ValueError("Invalid archived implementation reference")
        snapshot = c.read(c.local_file(package["root"], reference["manifest"]))
        validate(snapshot, definition)
        if snapshot["id"] != reference["id"] or c.digest(snapshot) != reference["sha256"]:
            raise ValueError("Archived implementation identity mismatch")
    else:
        # Old receipts predate implementation descriptors. Freeze their mapping
        # once; derive actual source identities from the archived package itself.
        compatibility = c.read(c.ROOT / "compat/legacy-backends-v1.json")
        key = definition["scheme"] + "/" + definition["release"]
        if key not in compatibility["backends"]:
            raise ValueError("Legacy package has no frozen backend mapping")
        backend = compatibility["backends"][key]
        mapping = [(backend["adapter"], "adapter.c"), *[(p, Path(p).name) for p in backend.get("sources", [])]]
        snapshot = describe(definition, "reference-v1", backend,
                            [{"path": p, "sha256": hashlib.sha256(c.local_file(package["root"], q).read_bytes()).hexdigest()} for p, q in mapping])
        validate(snapshot, definition)
    backend = snapshot["backend"]
    expected_sources = [Path(p).name for p in backend.get("sources", [])]
    if package["manifest"]["implementation"]["adapter"] != "adapter.c" or package["manifest"]["implementation"]["sources"] != expected_sources:
        raise ValueError("Archived implementation source list mismatch")
    for row in snapshot["source_inventory"]:
        name = "adapter.c" if row["path"] == backend["adapter"] else Path(row["path"]).name
        if hashlib.sha256(c.local_file(package["root"], name).read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError("Archived adapter differs from selected implementation")
    if snapshot["configurations"] is not None and specification["configuration"] not in snapshot["configurations"]:
        raise ValueError("Archived implementation did not declare this configuration")
    return snapshot
