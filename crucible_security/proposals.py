"""Repository dossiers and existing-website proposal exports. No network or code execution."""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from crucible_schemes import catalogue as c, implementations
from . import bounds, model

FORMAT = "crucible-proposal-dossier-v1"


def dossier(scheme, release=None, *, specification=None, implementation=None, notes=(), root=c.ROOT):
    d = c.construction(scheme,release,root)
    folder = f"schemes/{d['scheme']}/constructions/{d['release']}"
    route = c.read(root/folder/"stages.json")
    index,snapshots = implementations.registry(d,root)
    chosen = implementation or index["default"]
    snapshot = implementations.select(d,chosen,root=root) if chosen is not None else None
    paths = {f"schemes/{d['scheme']}/package.json",folder+"/definition.json",folder+"/stages.json",folder+"/"+d["specification_source"],folder+"/implementations.json"}
    if snapshot:
        entry = next(x for x in index["implementations"] if x["id"] == chosen)
        paths.add(folder+"/"+entry["manifest"])
        paths.update(x["path"] for x in snapshot["source_inventory"])
    spec_pin = None
    if specification is not None:
        source = c.local_file(root,specification)
        spec = c.read(source,limit=48*1024)
        if not isinstance(spec,dict) or spec.get("format") != "crucible-kem-spec-v1" or spec.get("version") != d["release"]:
            raise ValueError("Website specification must name the exact construction release")
        spec_pin = model.file_pin(specification,root)
        paths.add(specification)
    for name in notes:
        c.local_file(root,name);paths.add(name)
    claims = [r for config in d["configurations"] for r in bounds.for_model(d,config,root)]
    for p in sorted((root/"security/claims").glob("*.json")):
        r = c.read(p)
        if (r.get("target",{}).get("scheme"),r.get("target",{}).get("release")) == (d["scheme"],d["release"]):
            model.validate(r,root);claims.append(r);paths.add(p.relative_to(root).as_posix())
    for claim in claims:
        paths.add(claim["proof"]["path"])
        paths.update(pin["path"] for pin in claim["artifacts"])
    if len({r["id"] for r in claims}) != len(claims):
        raise ValueError("Duplicate attack record ID in proposal package")
    configs = {x["id"]:x for x in d["configurations"]}
    for claim in claims:
        target = claim["target"]
        if target["configuration"] not in configs:
            configs[target["configuration"]] = c.select(d,parameters=target["parameters"])
    model_hashes={model.MODEL_SHA256}
    for claim in claims:
        model_hashes.add(claim["comparison_model_sha256"])
        if claim.get("derivation"):
            model_hashes.add(claim["derivation"]["source_record"]["comparison_model_sha256"])
    return {
        "format":FORMAT,"scheme":d["scheme"],"release":d["release"],
        "specification_sha256":d["specification_sha256"],
        "website_specification":spec_pin,
        "implementation":None if snapshot is None else {"id":chosen,"sha256":c.digest(snapshot),"supported_configurations":snapshot["configurations"]},
        "parameter_domain":d["parameter_domain"],
        "configurations":[{"id":x["id"],"parameters":x["parameters"],
                           "protocol_sha256":model.protocol_identity(d,x,root),"correctness":x["correctness"]}
                          for x in configs.values()],
        "route":{"sha256":c.digest(route),"stages":route["stages"]},
        "security_model":model.MODEL,"security_model_sha256":model.MODEL_SHA256,"security_records":claims,
        "security_models":{sha:model.MODELS[sha] for sha in sorted(model_hashes)},
        "notes":list(notes),"inventory":[model.file_pin(p,root) for p in sorted(paths)],
        "status":"author-package; website review, implementation conformance and activation remain separate",
        "resource_reports":"Use the resource publication channel for exact matching implementation/profile receipts; absence stays uncalculated.",
    }


def validate_dossier(value, root=c.ROOT):
    if not isinstance(value,dict) or value.get("format") != FORMAT:
        raise ValueError("Invalid proposal dossier")
    pin = value.get("website_specification")
    if pin is not None: model.check_pin(pin,root)
    impl = value.get("implementation")
    expected = dossier(value.get("scheme"),value.get("release"),
                       specification=None if pin is None else pin["path"],
                       implementation=None if impl is None else impl["id"],
                       notes=value.get("notes",()),root=root)
    if c.canonical(value) != c.canonical(expected):
        raise ValueError("Proposal dossier is stale or does not match its pinned package")
    return {"sha256":c.digest(value),"configurations":len(value["configurations"]),
            "security_records":len(value["security_records"]),"status":"structure-and-local-content-checked; not admission"}


def save_dossier(output, *args, root=c.ROOT, **kwargs):
    value = dossier(*args,root=root,**kwargs)
    output = Path(output)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x") as stream:
        stream.write(json.dumps(value,indent=2,sort_keys=True)+"\n")
    return {"path":str(output),**validate_dossier(value,root)}


def export_website(dossier_path, repository, commit, *, root=c.ROOT):
    """Add an immutable dossier reference to the author's unchanged v1 proposal.

    Require all referenced files at the selected local Git commit. The website
    is still responsible for its complete schema validation and review. This
    does not claim the commit is present on GitHub or grant repository authority.
    """
    if not isinstance(repository,str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository) or any(x in {".",".."} for x in repository.split("/")):
        raise ValueError("Use a GitHub owner/repository identity")
    if not isinstance(commit,str) or not re.fullmatch(r"[0-9a-f]{40}",commit):
        raise ValueError("Use an immutable full Git commit")
    path = c.local_file(root,dossier_path)
    value = c.read(path)
    validate_dossier(value,root)
    if value["website_specification"] is None:
        raise ValueError("Supply an authored website specification before exporting")
    for pin in [model.file_pin(dossier_path,root),*value["inventory"]]:
        try:
            blob = subprocess.check_output(["git","show",commit+":"+pin["path"]],cwd=root,stderr=subprocess.DEVNULL)
        except subprocess.CalledProcessError:
            raise ValueError("Dossier and every referenced file must exist at the pinned commit") from None
        if hashlib.sha256(blob).hexdigest() != pin["sha256"]:
            raise ValueError("Pinned commit differs from the dossier's source inventory")
    spec = copy.deepcopy(c.read(root/value["website_specification"]["path"]))
    references = spec.get("references")
    if not isinstance(references,list) or len(references) >= 16:
        raise ValueError("Website proposal needs space for a repository reference")
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    references.append({"title":"Repository dossier; file SHA-256 "+sha,
                       "url":f"https://github.com/{repository}/blob/{commit}/{quote(dossier_path,safe='/')}"})
    # Existing implementation identity refers to the challenge artifact. Never
    # replace it with a measurement adapter or with the dossier's file hash.
    raw = json.dumps(spec,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
    if len(raw) > 48*1024:
        raise ValueError("Website proposal exceeds its 48 KiB compact JSON limit")
    return spec
