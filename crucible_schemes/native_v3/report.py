"""Generate the same four-panel observation view for any validated package."""
from copy import deepcopy
import json
from pathlib import Path
from . import contract as c, native as n, receipts
from .observations import METRICS,validate

SPEC_URL="https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Submission-Requirements/Algo-Specs-(PQC)"
COST_URL="https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Cost-(Evaluation-Criteria)"
ALL_OPS=(*c.OPERATIONS,"seed_expand","decapsulate_from_seed")
MEMORY=("peak_ram","stack_watermark","library_heap","process_rss")


def coverage(package,run,summary):
    """Evidence availability, not acceptance decisions or completeness scores."""
    m=package["manifest"]; all_fixed=all(r["kind"]=="fixed" for x in package["configurations"] for r in x["lengths"].values())
    complete=bool(summary) and all(v["complete"] for s in summary.values() for v in s["computation"].values())
    checks=run["adapter_checks"] if run else []
    checked=sum(a["outcome"]["status"]=="complete" and a["result"]["status"]==0 for a in checks)
    return [
        {"requirement":"Specification and parameter sets","basis":"2.B.1","status":"Declared","detail":"Local specification and exact parameter sets are hashed. Mathematical completeness, constants and rationale need review.","url":SPEC_URL},
        {"requirement":"All serialized input/output sizes","basis":"2.B.2 / 4.B.1","status":"Formulas evaluated" if all_fixed else "Mixed encoding evidence","detail":"Fixed rules are evaluated exactly; variable lengths retain declared bounds and observed distributions. Unknowns stay empty. Formula correctness needs specification review.","url":SPEC_URL},
        {"requirement":"Key generation, encapsulation, decapsulation","basis":"2.B.2 / 4.B.2–3","status":"Local measurements" if complete else "Missing or incomplete","detail":"Complete native calls, including randomness and serialization; raw outcomes retained. The profile defines exclusions and fresh-key workload.","url":COST_URL},
        {"requirement":"Platform description","basis":"2.B.2","status":"Partial" if run else "Missing","detail":"CPU, OS, architecture, memory, compiler and clock method are recorded where available. Operating frequency is not fixed or measured; this is not the historical NIST reference platform.","url":SPEC_URL},
        {"requirement":"Memory requirements","basis":"2.B.2","status":"Partial" if run else "Missing","detail":"Separate stack watermark and whole-process RSS, caller capacities and a matching RSS baseline. Heap coverage and total working RAM remain missing in this generic profile.","url":SPEC_URL},
        {"requirement":"Known-answer tests","basis":"2.B.3","status":"Files attached; review pending" if m["evidence"]["known_answer_tests"] else "Missing adapter-level suite","detail":f"{checked} of {len(checks)} configuration hooks report success. This does not establish known-answer conformance. Test coins, expected outputs and independent comparison must be checked.","url":SPEC_URL},
        {"requirement":"Failure behavior and retry cost","basis":"4.B.4","status":"Partial" if run else "Missing","detail":"Planned honest-call outcomes are retained without retries or dropping failed samples. No analytical failure bound, malformed-input coverage or retry protocol is inferred.","url":COST_URL},
        {"requirement":"Security claims and cryptanalysis","basis":"2.B.4–5","status":"Claims retained; assessment paused","detail":"Security, assumptions and side-channel statements are preserved as text. No measured security bits or approval is synthesized.","url":SPEC_URL},
        {"requirement":"Tradeoffs and application relevance","basis":"2.B.6 / 4.B","status":"Partial","detail":"Key reuse, storage representation and public setup delivery are explicit. Hardware, constrained devices and alternative workloads require additional profiles.","url":COST_URL},
        {"requirement":"Independent reproduction","basis":"Crucible evidence policy","status":"Outstanding","detail":"Hashes and structural checks identify and recompute recorded evidence; they do not attest truthful execution or constitute independent review.","url":None},
    ]


def bundle(package,run=None):
    summary=receipts.validate(run) if run else {}
    if run and run["package"]["package_id"]!=package["package_id"]: raise ValueError("Receipt belongs to another package revision")
    m=package["manifest"];sc=m["scheme"];imp=m["implementation"]
    scheme={"id":sc["id"],"scheme_id":sc["id"],"name":sc["name"],"release":sc["revision"],"group":"research",
            "axis_kind":"named-parameters","default_stage":1,"implementation_label":imp["label"],"storage_label":imp["private_key_representation"],
            "declaration_label":"Author package · specification review pending","operations":list(c.OPERATIONS),
            "configurations":[],"observations":[],"review":coverage(package,run,summary),"setup_artifacts":package["setup_artifacts"],
            "setup_description":imp["setup"]["description"]}
    if run:
        env=run["environment"]
        scheme["benchmark"]={"implementation":{"label":imp["label"],"language":"native"},"measured_at":run["finished_at"],"environment":{
            "cpu":env["cpu"],"runtime":"native serialized API · 1 thread","os":env["os"]+" "+env["os_release"],
            "compiler":run["build"]["compiler"],"cpu_affinity":env["cpu_affinity"],"threads":env["threads"]}}
    artifacts=[{"path":x["path"],"sha256":x["sha256"]} for x in package["inventory"]]
    if run: artifacts.append({"path":"run receipt (canonical payload digest)","sha256":run["sha256"]})
    for stage,config in enumerate(package["configurations"],1):
        claims=m["claims"]
        scheme["configurations"].append({"id":config["id"],"stage":stage,"label":config["label"],"tick_label":config["label"],
            "parameters_json":json.dumps(config["parameters"],sort_keys=True),"security_claim":claims["security"],"assumption_context":claims["assumptions"],
            "correctness":{"argument":claims["correctness"]},"assumption_id":sc["id"]+":"+sc["revision"]})
        subject={"scheme":sc["id"],"release":sc["revision"],"configuration":config["id"],"parameters_sha256":config["parameters_sha256"],"package_sha256":package["package_id"]}
        if run: subject["implementation_sha256"]=run["build"]["binary_sha256"]
        measures=summary.get(config["id"],{})

        def observation(metric,unit="bytes",value=None,kind="missing",semantics=None,scope="No numerical evidence supplied",**extra):
            record={"format":"crucible-evaluation-observation-draft-1","subject":dict(subject),"metric":metric,"unit":unit,"semantics":semantics or METRICS[metric][1],
                "value":value,"status":"available" if value is not None else "not-measured",
                "method":{"id":"serialized-native-honest-v1" if kind=="measurement" else "declared-encoding-v1" if kind=="specification" else "missing-evidence-v1",
                    "version":"1","kind":kind,"scope":scope,"assumption_ids":[],"comparison_profile":("local-run:"+run["sha256"]) if kind=="measurement" else "declared-primitive-encoding-v1" if kind=="specification" else None},
                "evidence":{"verification":"raw-samples-recomputed" if kind=="measurement" else "formula-recomputed" if kind=="specification" else "not-run","artifacts":artifacts,"sources":[]},
                "limitations":[],**extra}
            if "spread" in record: record["spread"]["kind"]="sample-IQR"
            validate(record);record["id"]=c.digest(record);scheme["observations"].append(record)
            return record

        for f in c.FIELDS:
            rule=config["lengths"][f];length_stats=measures.get("lengths",{}).get(f)
            scope="Primitive serialized "+f.replace("_"," ")+"; excludes certificates, framing, application data and separate setup. Declared rule requires specification review."
            if rule["kind"]=="fixed":
                observation(f+"_bytes",value=rule["exact"],kind="specification",semantics="exact-size",scope=scope,encoding=rule,display_label="Declared encoding · integer formula checked")
            elif rule["kind"]=="variable" and length_stats:
                observation(f+"_bytes",value=length_stats["median"],kind="measurement",semantics="sample-median-bytes",scope=scope,encoding=rule,
                    spread={"n":length_stats["n"],"low":length_stats["q1"],"high":length_stats["q3"]},
                    limitations=[f"Declared minimum {rule['minimum']} B; maximum {rule['maximum'] if rule['maximum'] is not None else 'not bounded'}; runner capacity {rule['capacity']} B. Capacity is an execution limit, not a cryptographic bound.",m["encodings"][f]["distribution"]],
                    display_label="Observed median encoding length · middle 50% shown")
            else:
                observation(f+"_bytes",scope=scope,encoding=rule,display_label="Variable length not sampled" if rule["kind"]=="variable" else "Encoding not specified")
        pk=config["lengths"]["public_key"];ct=config["lengths"]["ciphertext"]
        if pk["kind"]==ct["kind"]=="fixed":
            observation("fresh_exchange_bytes",value=pk["exact"]+ct["exact"],kind="specification",semantics="exact-size",scope="One complete public key plus one ciphertext. Separate public setup and protocol framing are excluded.")
        elif "fresh_exchange" in measures.get("lengths",{}):
            s=measures["lengths"]["fresh_exchange"]
            observation("fresh_exchange_bytes",value=s["median"],kind="measurement",semantics="sample-median-bytes",scope="Lengths added within each actual key/ciphertext pair, then summarized. Separate setup and framing excluded.",spread={"n":s["n"],"low":s["q1"],"high":s["q3"]},display_label="Observed paired key + ciphertext · median")
        else: observation("fresh_exchange_bytes")
        observation("private_seed_bytes",scope="This representation is not declared by this package",status="not-defined")
        for metric in ("classical","quantum","correctness"):
            observation(metric,unit="negative-log2-probability" if metric=="correctness" else "No calibrated work model",status="unestimated",scope=claims["correctness"] if metric=="correctness" else claims["security"])
        for op in ALL_OPS:
            data=measures.get("computation",{}).get(op);s=data["duration_ns"] if data else None
            if s:
                observation(op,"seconds",s["median"]/1e9,"measurement","sample-median",
                    "Complete native serialized call with randomness, import, validation, internal allocation, encoding and temporary cleanup. ce_open, driver allocation and post-checks excluded. Fresh key each trial; first call and warmups retained separately.",
                    spread={"n":s["n"],"low":s["q1"]/1e9,"high":s["q3"]/1e9},
                    statistics={"mean_seconds":s["mean"]/1e9,"min_seconds":s["min"]/1e9,"max_seconds":s["max"]/1e9,"runs":run["sampling"]["workers"],"warmups_per_run":run["sampling"]["warmups"],"run_medians_seconds":[v/1e9 for v in data["worker_medians_ns"]]},
                    limitations=["Single local host; scheduling, frequency and background activity are uncontrolled. Descriptive sample spread is not a confidence interval or worst-case bound."])
            else: observation(op,"seconds",status="not-measured" if op in c.OPERATIONS else "not-defined",scope="No complete accepted operation series; inspect raw planned outcomes" if data else "No supported measurement for this operation")
            for prefix in MEMORY:
                method={"stack_watermark":"stack","process_rss":"rss"}.get(prefix)
                mem=measures.get("memory",{}).get(op+":"+str(method));s=mem["values"] if mem and mem["complete"] else None
                if s:
                    baseline=measures["memory"].get(op+":rss-baseline",{}).get("values")
                    limitations=["This component is not total working RAM. Component maxima are not added."]
                    if method=="rss": limitations.append("Matching no-operation process baseline: "+(str(baseline["max"])+" B observed maximum; never subtracted." if baseline else "incomplete."))
                    else: limitations.append("Includes runtime/probe frames. Misses reserved unwritten stack and canary collisions; 1 MiB probe capacity.")
                    event=next(a["events"][0] for a in run["memory_attempts"] if a["configuration"]==config["id"] and a["operation"]==op and a["method"]==method)
                    observation(prefix+"_"+op,value=s["max"],kind="measurement",semantics="empirical-peak",buffers={k:event[k] for k in ("driver_io_capacity_bytes","verification_capacity_bytes","guard_bytes")},
                        scope=run["profile"]["memory"]["stack" if method=="stack" else "process_rss"],sample_range={"n":s["n"],"low":s["min"],"high":s["max"]},limitations=limitations)
                else: observation(prefix+"_"+op,scope="Not provided by this profile; do not substitute RSS or sum independent component maxima" if prefix in ("peak_ram","library_heap") else "No complete accepted memory series")
    return {"format":"crucible-evaluation-bundle-draft-1","status":"Local author-package preview; no admission or certification","schemes":[scheme],"package_id":package["package_id"]}


def render(bundle):
    objects=[];lookup={};packed=deepcopy(bundle)
    for scheme in packed["schemes"]:
        for record in scheme["observations"]:
            for field in ("subject","method","evidence","limitations"):
                value=record.pop(field);key=c.canonical(value)
                if key not in lookup: lookup[key]=len(objects);objects.append(value)
                record[field+"_ref"]=lookup[key]
    data=json.dumps({"bundle":packed,"objects":objects},separators=(",",":"),ensure_ascii=True).replace("<","\\u003c")
    return (n.HERE.parents[1]/"evaluation/preview-template.html").read_text().replace("__EVALUATION_DATA__",data)


def create(package,run,output):
    data=bundle(package,run);out=Path(output);out.mkdir(parents=True,exist_ok=False)
    (out/"observations.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
    (out/"coverage.json").write_text(json.dumps(data["schemes"][0]["review"],indent=2)+"\n")
    (out/"evaluation-preview.html").write_text(render(data))
