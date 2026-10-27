#!/usr/bin/env python3
"""Audit evidence and export parameter-indexed resource records for the website."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from crucible_schemes import catalogue as c
from crucible_schemes.evidence import audit_run,audit_package_binding,json_from
from crucible_schemes.memory import audit as audit_memory


def portable(value):
    # JSON numbers above the exact JavaScript integer range become explicit values.
    if type(value) is int and abs(value)>2**53-1:return {"type":"integer","decimal":str(value)}
    if isinstance(value,list):return [portable(x) for x in value]
    if isinstance(value,dict):return {k:portable(v) for k,v in value.items()}
    return value


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False);coverage=c.validate_all();timings=defaultdict(list);memory=defaultdict(list)
    runs=[]
    for path in sorted((ROOT/"evidence/runs").rglob("record.json")):
        check=audit_run(path);record=c.read(path);receipt=json_from(path.parent/"receipt.json")
        ref=str(path.relative_to(ROOT));comparison={"method":receipt["profile"],"environment":receipt["environment"],"sampling":receipt["sampling"],"compiler":receipt["build"]["compiler"]}
        timings[record["configuration"]].append({"record":ref,"status":check["status"],"comparison_profile":c.digest(comparison),
            "platform_identified":receipt["environment"]["identified"],"profile":comparison,
            "computation":record["summary"][record["configuration"]]["computation"],
            "memory_components":record["summary"][record["configuration"]]["memory"],"executable_footprint":record["executable_footprint"],
            "verification":record["verification"],"conformance":record["conformance"]})
        runs.append({"path":ref,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),**check})
    paths=list((ROOT/"evidence").rglob("memory.json"))+list((ROOT/"evidence").rglob("memory.json.gz"))
    for path in sorted(paths):
        audit_memory(path);record=json_from(path)
        from kemkit import contract
        package_path=path.parent.parent/"package"
        package=contract.load(package_path)
        selected=audit_package_binding(package,c.read(package_path/"specification.txt"))
        if package["package_id"]!=record["package_id"] or record["configurations"]!=[selected["id"]]:
            raise ValueError("Memory trace does not match its archived package")
        for config in record["configurations"]:
            rows=[x for x in record["attempts"] if x["configuration"]==config]
            by_op={op:{"planned":record["trials"],"measured":sum(x["status"]=="measured" for x in rows if x["operation"]==op),
                       "max_observed_bytes":max((x["summary"]["observed_peak_bytes"] for x in rows if x["operation"]==op and x["status"]=="measured"),default=None)} for op in ("keygen","encapsulate","decapsulate")}
            memory[config].append({"record":str(path.relative_to(ROOT)),"profile":record["profile"],"environment":record["environment"],"operations":by_op})
    rows=[];table=[]
    for item in coverage:
        d=c.construction(item["scheme"],item["release"]);observed=0;mem=0
        for config in d["configurations"]:
            point=c.costs(d,config);point["native_evidence"]=timings.get(config["id"],[]);point["memory_evidence"]=memory.get(config["id"],[])
            point["definition"]=f"schemes/{d['scheme']}/constructions/{d['release']}/definition.json"
            observed+=any(x["status"]=="measured" for x in point["native_evidence"]);mem+=bool(point["memory_evidence"]);rows.append(point)
        table.append({**item,"native_configurations_measured":observed,"massif_configurations_measured":mem})
    export={"format":"crucible-resource-catalogue-v1","integer_encoding":"Integers beyond 2^53-1 are objects with type=integer and exact decimal text",
        "coverage":table,"configurations":rows,"native_runs":runs,
        "limitations":["Local timing pilots use small samples and uncontrolled hosts; no equal-security comparison is implied",
                       "Correctness entries are scoped claims, not inferred from benchmarking","Memory quantities retain distinct scopes; total working RAM is not fabricated"]}
    (a.output/"resources.json").write_text(json.dumps(portable(export),indent=2,sort_keys=True)+"\n")
    lines=["# Coverage of the current packages","","Automatically derived from audited records. Counts refer to exact parameter configurations.","",
           "| Scheme | Construction | Configurations | Native pilots | Heap + stack profile |","|---|---|---:|---:|---:|"]
    lines += [f"| {x['scheme']} | {x['release']} | {x['configurations']} | {x['native_configurations_measured']} | {x['massif_configurations_measured']} |" for x in table]
    lines += ["","Communication is declared for all configurations. Native measurements cross-check actual serialized lengths for the measured implementations. Complete private-key encodings are also specified, including research RSA certificates and EC context tags; private keys are storage, not transmitted messages.","",
              "Native pilots: two workers, one warmup and three measured sequences per worker, plus separate memory attempts. These establish pipeline coverage; they are not controlled performance rankings.","",
              "Heap + stack results use the separately identified Linux Massif profile. Static storage, mappings, allocator effects and snapshot limits prevent labeling this an exact total-RAM requirement. Whole-process RSS and stack-watermark observations remain available in native receipts.","",
              "Correctness claims and their assumptions are preserved. No numerical security estimate or negligible correctness-failure bound is inferred from these runs."]
    (a.output/"COVERAGE.md").write_text("\n".join(lines)+"\n")
    print(json.dumps({"configurations":len(rows),"native_runs":len(runs),"native_configurations":sum(x["native_configurations_measured"] for x in table),"massif_configurations":len(memory),"output":str(a.output)}))


if __name__=="__main__":main()
