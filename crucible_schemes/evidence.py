"""Lossless compressed evidence transport and read-only benchmark audit."""
import gzip
import hashlib
import json
from pathlib import Path
import sys
from . import catalogue as c


def bytes_from(path,limit=128*1024*1024):
    path=Path(path)
    if not path.exists() and path.with_suffix(path.suffix+".gz").is_file():path=path.with_suffix(path.suffix+".gz")
    with (gzip.open(path,"rb") if path.suffix==".gz" else path.open("rb")) as f:raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError("Evidence exceeds decompressed inspection limit")
    return raw


def json_from(path):
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from kemkit.contract import json_data
    return json_data(bytes_from(path))


def compress(path):
    """Transport changes only: preserve every decompressed byte and its digest."""
    path=Path(path);raw=path.read_bytes();target=path.with_suffix(path.suffix+".gz")
    with target.open("xb") as f:f.write(gzip.compress(raw,mtime=0))
    if bytes_from(target)!=raw:raise ValueError("Compressed evidence did not round-trip")
    path.unlink()
    return target


def audit_package_binding(package, specification, *, definition=None):
    """Bind an archived native package to the declared construction and codecs."""
    manifest = package["manifest"]
    if definition is None:
        definition = c.construction(manifest["scheme"]["id"], manifest["scheme"]["revision"])
    elif (definition['scheme'], definition['release']) != (manifest['scheme']['id'], manifest['scheme']['revision']):
        raise ValueError('Archived definition identifies a different construction')
    selected = c.select(definition, parameters=specification["parameters"])
    if (specification["configuration"] != selected["id"]
            or specification["specification_sha256"] != definition["specification_sha256"]
            or [x["id"] for x in package["configurations"]] != [selected["id"]]):
        raise ValueError("Native package construction binding mismatch")
    expected = {k: {"kind": "fixed", "bytes": v} for k, v in selected["sizes"].items()}
    if manifest["encodings"] != expected:
        raise ValueError("Measured codecs differ from declared resource sizes")
    if (selected["setup"].get("kind") not in ("none", "fixed-built-in")
            or selected["setup"].get("delivery_bytes") != 0
            or manifest["implementation"]["setup"]["kind"] != "none"):
        raise ValueError("Three-operation package omits a separate setup boundary")
    if manifest["implementation"]["private_key_representation"] != selected["private_key_representation"]:
        raise ValueError("Private-key representation mismatch")
    from .implementations import archived
    implementation = archived(package, specification, definition)
    from .materialize import native_parameters
    if c.canonical(package["configurations"][0]["parameters"]) != c.canonical(native_parameters(definition, selected, implementation["backend"])):
        raise ValueError("Native parameters differ from the declared configuration")
    return selected


def audit_run(path,check_local_artifacts=False):
    path=Path(path);record=c.read(path)
    if record["format"]!="crucible-benchmark-record-v1":raise ValueError("Unknown benchmark record")
    raw=bytes_from(path.parent/"receipt.json");receipt=json_from(path.parent/"receipt.json")
    if hashlib.sha256(raw).hexdigest()!=record["receipt_sha256"] or receipt["sha256"]!=record["payload_sha256"]:raise ValueError("Receipt identity mismatch")
    from .runners import kit
    contract,native,receipts=kit(receipt["profile"]["id"])
    summary=receipts.validate(receipt,check_local_artifacts)
    if summary!=record["summary"]:raise ValueError("Benchmark summary differs from raw receipt")
    if set(summary)!={record["configuration"]}:raise ValueError("Configuration identity mismatch")
    package=contract.load(path.parent/"package")
    if package["package_id"]!=record["package_id"] or package["package_id"]!=receipt["package"]["package_id"]:raise ValueError("Archived package differs from measured source")
    spec=c.read(path.parent/"package/specification.txt")
    if spec["configuration"]!=record["configuration"] or c.canonical(spec["parameters"])!=c.canonical(record["parameters"]):raise ValueError("Specification/configuration binding mismatch")
    selected=audit_package_binding(package,spec)
    if hashlib.sha256(native.config_header(package).encode()).hexdigest() != receipt["build"]["config_table_sha256"]:
        raise ValueError("Compiled parameter-table identity mismatch")
    for dependency in receipt["build"]["dependency_evidence"]:
        identity=dependency["record"].get("configuration")
        if identity is not None and identity != selected["id"]:
            raise ValueError("Dependency belongs to a different configuration")
        if identity is not None and c.canonical(dependency["record"]["parameters"]) != c.canonical(selected["parameters"]):
            raise ValueError("Compiled dependency parameters differ from the construction")
    from .implementations import archived
    implementation=archived(package,spec,c.construction(record['scheme'],record['release']))
    identity={"id":implementation["id"],"sha256":c.digest(implementation)}
    if "implementation" in record and record["implementation"]!=identity:
        raise ValueError("Benchmark implementation identity mismatch")
    backend=implementation["backend"]
    if backend.get("compiled_parameters") and not any(x["record"].get("configuration")==selected["id"] for x in receipt["build"]["dependency_evidence"]):
        raise ValueError("Compiled parameters lack a configuration-bound dependency")
    if (selected["id"]!=record["configuration"] or package["manifest"]["scheme"]["id"]!=record["scheme"]
            or package["manifest"]["scheme"]["revision"]!=record["release"]):raise ValueError("Construction specification mismatch")
    if check_local_artifacts and Path(receipt["build"]["binary"]).stat().st_size != record["executable_footprint"]["binary_file_bytes"]:
        raise ValueError("Executable footprint differs from retained binary")
    complete=all(y["complete"] for x in summary.values() for y in x["computation"].values())
    if record["status"]!=("measured" if complete else "incomplete"):raise ValueError("Incorrect completeness label")
    return {"configuration":record["configuration"],"implementation":identity,"status":record["status"],"verification":"Offline consistency check; not independent reproduction"}
