"""Rebuild the known-bound projection without running submitted attack code."""
import hashlib
import json
from pathlib import Path

from crucible_schemes import catalogue as c
from . import bounds, model


def project(root=c.ROOT, model_name="ram"):
    selected_model=model.profile(model_name)
    selected_sha=c.digest(selected_model)
    reviews = c.read(root/"security/reviews.json")
    assessments = c.read(root/"security/coverage.json")
    if set(assessments) != {"format", "assessments"} or assessments["format"] != "crucible-security-coverage-v1":
        raise ValueError("Invalid coverage inventory")
    by_target = {}
    for row in assessments["assessments"]:
        if set(row) != {"scheme", "release", "path", "remaining"} or (row["scheme"],row["release"]) in by_target:
            raise ValueError("Invalid or repeated coverage assessment")
        by_target[row["scheme"],row["release"]] = row
    supplemental = [c.read(p) for p in sorted((root/"security/claims").glob("*.json"))]
    for record in supplemental:
        model.validate(record,root)
    other_models=[{"record_id":r["id"],"model_sha256":r["comparison_model_sha256"]}
                  for r in supplemental if r["comparison_model_sha256"] != selected_sha]
    supplemental=[r for r in supplemental if r["comparison_model_sha256"] == selected_sha]
    all_records, series, seen_ids = [], [], set()
    seen_targets = set()
    for family in c.read(root/"catalogue.json")["packages"]:
        for release in c.family(family["id"],root)["constructions"]:
            definition = c.construction(family["id"],release["id"],root)
            identity = definition["scheme"],definition["release"]
            seen_targets.add(identity)
            folder = root/"schemes"/identity[0]/"constructions"/identity[1]
            route = c.read(folder/"stages.json")
            ordinals = {r["configuration"]: i+1 for i,r in enumerate(route["stages"])}
            configs = []
            available = {x["id"]:x for x in definition["configurations"]}
            for r in supplemental:
                t = r["target"]
                if (t["scheme"],t["release"]) == identity and t["configuration"] not in available:
                    available[t["configuration"]] = c.select(definition,parameters=t["parameters"])
            for config in available.values():
                records = bounds.for_model(definition,config,root,model_name)
                records.extend(r for r in supplemental if r.get("target",{}).get("configuration") == config["id"])
                candidates, accepted = [], []
                for record in records:
                    computed = model.validate(record,root)
                    if record["id"] in seen_ids:
                        raise ValueError("Duplicate attack record ID")
                    seen_ids.add(record["id"])
                    review = model.review_status(record,reviews)
                    entry = {"record": record, "computed": computed, "review": review}
                    all_records.append(entry)
                    if computed["meets_success_target"] and not computed["unproved_dependencies"]:
                        if review in {"pending","accepted"}: candidates.append(entry)
                        if review == "accepted": accepted.append(entry)
                def best(rows):
                    if not rows: return None
                    winner = min(rows,key=lambda r:int(r["computed"]["total_gates_upper_bound"]))
                    return {"record_id": winner["record"]["id"], "record_sha256": winner["computed"]["record_sha256"],
                            "total_gates_upper_bound": winner["computed"]["total_gates_upper_bound"],
                            "log2_gates_upper_bound": winner["computed"]["log2_gates_upper_bound"], "review": winner["review"]}
                configs.append({"id":config["id"],"label":config.get("alias",config["id"]),
                                "stage":ordinals.get(config["id"]),"parameters":config["parameters"],
                                "reviewed_bound":best(accepted),"supplied_bound":best(candidates)})
            assessment = by_target.get(identity,{"path":"No attack-bound assessment supplied.","remaining":"Document a proof path and applicability obligations for this construction."})
            series.append({"scheme":identity[0],"release":identity[1],"assessment":assessment,
                           "configurations":configs,"route_sha256":c.digest(route)})
    if set(by_target)-seen_targets:
        raise ValueError("Coverage assessment references a missing construction")
    if any(r["id"] not in seen_ids for r in supplemental):
        raise ValueError("Submitted attack record has no matching exact configuration")
    proof_documents = {}
    for entry in all_records:
        record = entry["record"]
        for pin in [record["proof"],*[p for p in record["artifacts"] if p["path"].endswith(".txt")]]:
            proof_documents[pin["sha256"]] = {"path":pin["path"],"text":c.local_file(root,pin["path"]).read_text()}
    return {"format":"crucible-security-projection-v2","model":selected_model,"model_sha256":selected_sha,
            "metric":model.metric(selected_sha),"other_model_records":other_models,
            "meaning":"Lowest documented finite attack-work upper bounds under one common model.",
            "records":all_records,"series":series,"proof_documents":proof_documents,
            "summary":{"constructions":len(series),"configurations":sum(len(s["configurations"]) for s in series),
                       "proof_records":len(all_records),"supplied_coverage":sum(x["supplied_bound"] is not None for s in series for x in s["configurations"]),
                       "reviewed_coverage":sum(x["reviewed_bound"] is not None for s in series for x in s["configurations"])}}


def build(output, root=c.ROOT, model_name="ram"):
    from .dashboard import render
    projection = project(root,model_name)
    output = Path(output)
    output.mkdir(parents=True,exist_ok=True)
    (output/"bounds.json").write_text(json.dumps(projection,indent=2,sort_keys=True,allow_nan=False)+"\n")
    (output/"dashboard.html").write_text(render(projection))
    manifest = {"format":"crucible-security-report-files-v1","files":[
        {"path":name,"sha256":hashlib.sha256((output/name).read_bytes()).hexdigest()}
        for name in ("bounds.json","dashboard.html")]}
    (output/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    return {"output":str(output),**projection["summary"]}
