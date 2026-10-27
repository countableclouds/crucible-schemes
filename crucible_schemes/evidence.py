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


def audit_run(path,check_local_artifacts=False):
    path=Path(path);record=c.read(path)
    if record["format"]!="crucible-benchmark-record-v1":raise ValueError("Unknown benchmark record")
    raw=bytes_from(path.parent/"receipt.json");receipt=json_from(path.parent/"receipt.json")
    if hashlib.sha256(raw).hexdigest()!=record["receipt_sha256"] or receipt["sha256"]!=record["payload_sha256"]:raise ValueError("Receipt identity mismatch")
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from kemkit import contract,receipts
    summary=receipts.validate(receipt,check_local_artifacts)
    if summary!=record["summary"]:raise ValueError("Benchmark summary differs from raw receipt")
    if set(summary)!={record["configuration"]}:raise ValueError("Configuration identity mismatch")
    package=contract.load(path.parent/"package")
    if package["package_id"]!=record["package_id"] or package["package_id"]!=receipt["package"]["package_id"]:raise ValueError("Archived package differs from measured source")
    spec=c.read(path.parent/"package/specification.txt")
    if spec["configuration"]!=record["configuration"] or c.canonical(spec["parameters"])!=c.canonical(record["parameters"]):raise ValueError("Specification/configuration binding mismatch")
    d=c.construction(record["scheme"],record["release"]);selected=c.select(d,parameters=record["parameters"])
    if selected["id"]!=record["configuration"] or spec["specification_sha256"]!=d["specification_sha256"]:raise ValueError("Construction specification mismatch")
    complete=all(y["complete"] for x in summary.values() for y in x["computation"].values())
    if record["status"]!=("measured" if complete else "incomplete"):raise ValueError("Incorrect completeness label")
    return {"configuration":record["configuration"],"status":record["status"],"verification":"Offline consistency check; not independent reproduction"}
