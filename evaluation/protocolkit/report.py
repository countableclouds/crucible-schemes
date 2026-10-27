"""Four-panel projection from executable flows and reproducible numeric receipts."""
from copy import deepcopy
import json
import math
from pathlib import Path
from kemkit import contract as c, report as legacy, native as old
from . import trace
from .model import require

SAFE_INTEGER=2**53-1

def validate_profile(p):
    # Generic execution accepts named conditional workloads. Publication under
    # the reserved fresh baseline is stricter: no cache can erase its transfers.
    for flow in p["flows"]:
        if flow["id"]=="fresh": require(not any(s["kind"]=="cached" for s in flow["steps"]),"The fresh baseline cannot assume cached public inputs; choose a separate conditional scenario")

def validate_projection(data):
    """Reject ambiguous quantities or incomplete graph selections before render."""
    for scheme in data["schemes"]:
        seen=set();configs={x["id"] for x in scheme["configurations"]}
        required=set(scheme["communication_views"])|set(scheme["operations"])|{"classical","quantum","correctness","private_key_bytes","private_seed_bytes"}
        required|={prefix+"_"+op for op in scheme["operations"] for prefix in ("process_rss","peak_ram","stack_watermark","library_heap")}
        for r in scheme["observations"]:
            identity=(r["subject"]["configuration"],r["metric"]);require(identity not in seen and identity[0] in configs,"Duplicate or unknown graph observation");seen.add(identity)
            require(r["id"]==c.digest({k:v for k,v in r.items() if k!="id"}),"Observation identity differs from projection")
            if r["status"]=="available":
                value=r["value"];require(type(value) in (int,float) and math.isfinite(value) and value>=0,"Available graph values must be finite nonnegative numbers")
                if r["semantics"]=="exact-size": require(type(value) is int and value<=SAFE_INTEGER,"Exact graph bytes must be safe integers")
            else: require(r["value"] is None,"Missing/out-of-range evidence cannot carry a plotted value")
            if "exact_decimal" in r: require(r["status"]=="exact-outside-chart-range" and isinstance(r["exact_decimal"],str) and r["exact_decimal"].isdigit() and int(r["exact_decimal"])>SAFE_INTEGER,"Invalid exact decimal escape")
        require(all((cfg,metric) in seen for cfg in configs for metric in required),"Graph selection lacks an explicit observation")

def apply_practical_baseline(p,s,warm_run):
    """Default to complete warmed native calls; keep first-call evidence optional.

    The two samplers have different source identities and workload contracts.
    Their numbers are never merged, normalized or silently substituted.
    """
    cold_ops=list(s["operations"]);cold_labels=dict(s["operation_labels"])
    first_flow=p["flows"][0]
    displayed_cold=[op for op in cold_ops if s["operation_groups"][op]==first_flow["label"]]
    s["benchmarks"]={}
    if "benchmark" in s: s["benchmarks"]["serialized-process-per-call-v1"]=s["benchmark"]
    for r in s["observations"]:
        if r["metric"] in cold_ops: r["metric"]="first."+r["metric"]
        else:
            for prefix in ("process_rss","peak_ram","stack_watermark","library_heap"):
                if r["metric"].startswith(prefix+"_") and r["metric"][len(prefix)+1:] in cold_ops:
                    r["metric"]=prefix+"_first."+r["metric"][len(prefix)+1:];break
    baseline=legacy.bundle(p["base"],warm_run)["schemes"][0]
    if warm_run:
        require(p["manifest"]["backend"]=="ce-kem-v1","The current warmed runner supports only the complete three-operation bridge; other native interfaces need a separately implemented warm profile")
        s["benchmarks"]["serialized-native-honest-v1"]=baseline["benchmark"]
        s["benchmark"]=baseline["benchmark"]
    prefixes=("process_rss","peak_ram","stack_watermark","library_heap")
    metrics=set(c.OPERATIONS)|{prefix+"_"+op for op in c.OPERATIONS for prefix in prefixes}
    for original in baseline["observations"]:
        if original["metric"] not in metrics: continue
        r=deepcopy(original);r["subject"]["protocol_sha256"]=p["protocol_id"]
        if r["metric"] in c.OPERATIONS:
            r["display_label"]="Warmed library · complete serialized call · fresh keys" if r["status"]=="available" else "Baseline timing not supplied · first-call results are separate"
        s["observations"]=[old_record for old_record in s["observations"] if not (old_record["metric"]==r["metric"] and old_record["subject"]["configuration"]==r["subject"]["configuration"])]
        s["observations"].append(r)
    s["operations"]=list(c.OPERATIONS)+["first."+op for op in displayed_cold]
    s["operation_labels"]={"keygen":"Key generation","encapsulate":"Encapsulation","decapsulate":"Decapsulation",**{"first."+op:cold_labels[op] for op in displayed_cold}}
    s["operation_groups"]={**{op:"Baseline · warmed library" for op in c.OPERATIONS},**{"first."+op:"Optional · first call" for op in displayed_cold}}
    s["default_memory"]="private_key_bytes"
    s["memory_views"]={"private_key_bytes":s["storage_label"],"stack_watermark":"Peak stack · observed","process_rss":"Process footprint · supplementary"}
    if not warm_run: s["memory_views"].pop("stack_watermark")
    measured=bool(warm_run) and all(r["status"]=="available" for r in baseline["observations"] if r["metric"] in c.OPERATIONS)
    for row in s["review"]:
        if row["requirement"]=="Key generation, encapsulation, decapsulation": row.update(status="Baseline measured" if measured else "Baseline missing or incomplete",detail="The default is the warmed-library serialized native profile. Fresh-process first-call measurements are optional and never substituted for a missing baseline.")
        if row["requirement"]=="Memory requirements": row.update(status="Storage and scoped measurements",detail="Private-key storage is exact. Available stack and whole-process measurements retain their own method; neither is relabeled total working RAM. Coherent live-memory coverage remains outstanding.")

def bundle(p,run=None,warm_run=None):
    validate_profile(p)
    summary=trace.validate(run) if run else {}
    if run: require(run["package"]["protocol_id"]==p["protocol_id"],"Receipt belongs to another protocol revision")
    # Retain claims and fixed component encodings, but replace all runtime/memory
    # fields with this profile's results. No mixing of old and new measurements.
    data=legacy.bundle(p["base"]);s=data["schemes"][0];s["name"]=s["name"].replace("common runner","executable protocol")
    s["declaration_label"]="Executable protocol · specification review pending"
    s["communication_views"]={"public_key_bytes":"Public-key object","ciphertext_bytes":"Ciphertext object"}
    s["operations"]=[];s["operation_labels"]={};s["operation_groups"]={};s["default_memory"]="process_rss"
    s["wire_description"]="Scenario totals include every declared transfer. Objects and transport overhead are distinct."
    s["default_communication"]="flow-fresh_bytes" if any(f["id"]=="fresh" for f in p["flows"]) else "flow-"+p["flows"][0]["id"]+"_bytes"
    artifacts=[{"path":"protocol package identity","sha256":p["protocol_id"]}]
    if run:
        artifacts.append({"path":"numeric execution receipt","sha256":run["sha256"]});env=run["environment"]
        s["benchmark"]={"implementation":{"label":s["implementation_label"],"language":"native"},"measured_at":run["finished_at"],"environment":{"cpu":env["cpu"],"runtime":"first serialized call in fresh process","os":env["os"]+" "+env["os_release"],"compiler":run["build"]["compiler"],"cpu_affinity":env["cpu_affinity"],"threads":1}}
    s["review"]=deepcopy(s["review"])
    complete=bool(summary) and all(v["complete"] for cfg in summary.values() for v in cfg.values())
    for row in s["review"]:
        if row["requirement"]=="Key generation, encapsulation, decapsulation": row.update(status="Local measurements" if complete else "Missing or incomplete",detail="All scheduled flow attempts are retained. Native call time is separated from library initialization, IPC and offline checks; each result identifies its input scenario and exact step.")
        if row["requirement"]=="Platform description": row["status"]="Partial" if run else "Missing"
        if row["requirement"]=="Memory requirements": row.update(status="Process footprint only" if run else "Missing",detail="Process high-water RSS before and after each operation and driver I/O capacities are recorded. This profile does not measure stack, heap or total algorithm-only working RAM.")
        if row["requirement"]=="Known-answer tests": row.update(status="Not exercised by this runner",detail="Independent vectors and deterministic coin injection remain a separate conformance gate. Honest agreement and matching lengths do not establish conformance.")
        if row["requirement"]=="Failure behavior and retry cost": row["status"]="Partial" if run else "Missing"
    s["review"].insert(0,{"requirement":"Executable flow and communication accounting","status":"Trace checked" if complete else "Declaration checked; execution incomplete" if run else "Declaration checked","basis":"Crucible protocol v1","detail":"Party ownership, setup delivery, explicit caches, encoded lengths and finite scenarios are checked. This does not prove that native code implements the intended cryptography."})
    s["review"].insert(1,{"requirement":"Native timing and process footprint","status":"Measured" if run else "Missing","basis":"serialized-process-per-call-v1","detail":"Per-step timing, library initialization and process RSS are recorded separately. Total algorithm RAM, constant-time behavior and conformance remain separate assessments."})
    # Legacy coverage rows specifically describe its warm-loop runner. Keep only
    # source-review/security rows here instead of inventing conformance credit.
    s["review"]=[x for x in s["review"] if x["requirement"] not in ("Performance measurements","Memory measurements")]
    for cfg in p["configurations"]:
        old_records=[r for r in s["observations"] if r["subject"]["configuration"]==cfg["id"]]
        subject=deepcopy(old_records[0]["subject"]);subject["protocol_sha256"]=p["protocol_id"]
        if run: subject["implementation_sha256"]=run["build"]["binary_sha256"]
        def add(metric,label,value=None,unit="bytes",semantics="exact-size",scope="No numerical evidence",kind="missing",**extra):
            s["observations"][:]=[r for r in s["observations"] if not (r["subject"]["configuration"]==cfg["id"] and r["metric"]==metric)]
            record={"format":"crucible-protocol-observation-v1","subject":subject,"metric":metric,"display_label":label,"unit":unit,"value":value,"semantics":semantics,"status":"available" if value is not None else "not-measured",
                    "method":{"id":"serialized-process-per-call-v1" if kind=="measurement" else "executable-flow-accounting-v1","version":"1","kind":kind,"scope":scope,"assumption_ids":[],"comparison_profile":("local-run:"+run["sha256"]) if kind=="measurement" else "protocol:"+p["protocol_id"]},
                    "evidence":{"verification":"raw-samples-recomputed" if kind=="measurement" else "formula-recomputed" if kind=="specification" else "not-run","artifacts":artifacts,"sources":p["manifest"]["references"]},"limitations":[],**extra}
            # Exact integers survive JSON/JS without silent IEEE-754 rounding.
            # The graph omits values it cannot plot faithfully; the exact decimal
            # remains visible in the value and evidence panel.
            if type(value) is int and abs(value)>SAFE_INTEGER: record["exact_decimal"]=str(value);record["value"]=None;record["status"]="exact-outside-chart-range"
            record["id"]=c.digest(record);s["observations"].append(record);return record
        for r in old_records:
            if type(r["value"]) is int and r["value"]>SAFE_INTEGER:
                r["exact_decimal"]=str(r["value"]);r["value"]=None;r["status"]="exact-outside-chart-range";r["id"]=c.digest({k:v for k,v in r.items() if k!="id"})
        if run:
            first=p["flows"][0];first_summary=summary[cfg["id"]][first["id"]]
            for field in c.FIELDS:
                rule=next(x["lengths"][field] for x in p["base"]["configurations"] if x["id"]==cfg["id"])
                if rule["kind"]!="variable" or not first_summary["complete"]: continue
                types={name for name,t in p["manifest"]["types"].items() if t["length"]=={"encoding":field}}
                found=next(((step_index,arg_index) for step_index,step in enumerate(first["steps"]) if step["kind"]=="call" for arg_index,(_,typ) in enumerate(sorted(p["manifest"]["operations"][step["operation"]]["outputs"].items())) if typ in types),None)
                if found:
                    step_index,arg_index=found
                    values=[a["events"][step_index]["metadata"]["lengths"][arg_index] for a in run["attempts"] if a["configuration"]==cfg["id"] and a["flow"]==first["id"]];stats=old.stats(values)
                    add(field+"_bytes","Observed mean encoding length · "+first["label"],stats["mean"],semantics="sample-mean-bytes",kind="measurement",scope="Actual object lengths from the first producing step in the named scenario. Complete attempts only; incomplete series is withheld.",encoding=rule,
                        limitations=[f"Declared minimum {rule['minimum']} B; maximum {rule['maximum'] if rule['maximum'] is not None else 'unknown'}. Observed median {stats['median']} B and maximum {stats['max']} B; n={stats['n']}. Capacity is not a bound."])
        for flow_index,f in enumerate(p["flows"]):
            measure=summary.get(cfg["id"],{}).get(f["id"],{});cost=measure.get("declared") or trace.static_cost(p,cfg,f);observed=measure.get("observed_bytes")
            metric="flow-"+f["id"]+"_bytes";s["communication_views"][metric]=f["label"]+" · total"
            common={"flow_cost":cost,"flow_observed":observed,"flow_label":f["label"],"limitations":[f["description"],*cost["cache_preconditions"],"Declared formulas and interface completeness require review. Observed lengths do not prove a worst-case bound."]}
            if cost["exact"] is not None: add(metric,"All declared transfers · exact scenario total",cost["exact"],scope=f["description"],kind="specification",**common)
            else: add(metric,"Observed mean per complete scenario" if observed else "Variable or unknown total · samples required",observed["mean"] if observed else None,semantics="sample-mean-bytes",scope="Sum all sends within each actual trace before averaging; successful-only filtering is prohibited.",kind="measurement" if observed else "missing",**common)
            if f["exchanges"]>1:
                avg_metric="flow-"+f["id"]+"-per-exchange_bytes";s["communication_views"][avg_metric]=f["label"]+" · per exchange"
                value=cost["exact"]/f["exchanges"] if cost["exact"] is not None and cost["exact"]<=SAFE_INTEGER else observed["mean"]/f["exchanges"] if observed else None
                avg=add(avg_metric,"Finite scenario total ÷ exchange count",value,unit="bytes/exchange",semantics="amortized-bytes",scope="Amortization uses this finite exchange horizon and recipient/cache pattern, not unlimited reuse.",kind="specification" if cost["exact"] is not None else "measurement" if observed else "missing",**common)
                if cost["exact"] is not None and cost["exact"]>SAFE_INTEGER: avg.update(status="exact-outside-chart-range",exact_fraction=cost["exact_per_exchange"])
            if cost["exact"] is None:
                for suffix,label,val,sem,kind in (("-bound","Declared upper bound",cost["maximum"],"upper-bound-bytes","specification"),("-observed-max","Observed maximum",observed["max"] if observed else None,"empirical-peak","measurement" if observed else "missing")):
                    s["communication_views"]["flow-"+f["id"]+suffix+"_bytes"]=f["label"]+" · "+label.lower()
                    add("flow-"+f["id"]+suffix+"_bytes",label+(" · "+cost["maximum_kind"] if val is None else ""),val,semantics=sem,kind=kind,scope="A declared bound and a maximum seen in this sample are different evidence.",**common)
            for step in f["steps"]:
                if step["kind"]!="call": continue
                op=step["operation"];metric=op if flow_index==0 and sum(x.get("operation")==op for x in f["steps"])==1 else f["id"]+"."+step["id"]
                if metric not in s["operations"]: s["operations"].append(metric)
                title={"keygen":"Key generation","encapsulate":"Encapsulation","decapsulate":"Decapsulation","setup":"Setup"}.get(op,op.replace("_"," ").capitalize())
                repeats=[x for x in f["steps"] if x.get("operation")==op]
                s["operation_labels"][metric]=title+(" · exchange "+str(repeats.index(step)+1) if len(repeats)>1 else "")
                s["operation_groups"][metric]=f["label"]
                v=measure.get("calls",{}).get(step["id"],{});timing=v.get("duration_ns")
                scope="Scenario: "+f["label"]+". Step: "+step["id"]+". "+(run["profile"]["timing"] if run else "Native receipt missing.")
                add(metric,f["label"]+" · first native call in fresh process" if timing else "Native timing unavailable",timing["median"]/1e9 if timing else None,"seconds","sample-median",scope,"measurement" if timing else "missing",
                    **({"spread":{"kind":"sample-IQR","n":timing["n"],"low":timing["q1"]/1e9,"high":timing["q3"]/1e9},"protocol_statistics":{"n":timing["n"],"mean_ns":timing["mean"],"min_ns":timing["min"],"max_ns":timing["max"],"init_median_ns":v["init_ns"]["median"]}} if timing else {}),
                    limitations=["Host frequency, scheduling and background load are uncontrolled. OS instruction/data caches may be warm. This profile does not measure steady-state throughput or end-to-end protocol latency.","Key generation in a cached scenario constructs the fixture; it is not charged as online sender work."])
                for prefix in ("process_rss","peak_ram","stack_watermark","library_heap"):
                    value=v.get("rss_peak_bytes") if prefix=="process_rss" else None
                    add(prefix+"_"+metric,"Process high-water RSS · includes runtime and initialization" if prefix=="process_rss" else "No measurement in this profile",value,"bytes","empirical-peak",(run["profile"]["memory"] if run else "Native receipt missing."),"measurement" if value is not None else "missing",
                        limitations=["Process footprint is not algorithm-only RAM. Different component maxima must not be added."])
    def safe_numbers(value):
        if type(value) is int and abs(value)>SAFE_INTEGER: return str(value)
        if isinstance(value,dict): return {k:safe_numbers(v) for k,v in value.items()}
        if isinstance(value,list): return [safe_numbers(v) for v in value]
        return value
    apply_practical_baseline(p,s,warm_run)
    s["communication_order"]=list(s["communication_views"])
    data=safe_numbers(data)
    for scheme in data["schemes"]:
        for record in scheme["observations"]: record["id"]=c.digest({k:v for k,v in record.items() if k!="id"})
    data["protocol_id"]=p["protocol_id"];validate_projection(data);return data

def create(p,run,output,warm_run=None):
    data=bundle(p,run,warm_run);out=Path(output);out.mkdir(parents=True,exist_ok=False)
    (out/"observations.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
    (out/"evaluation-preview.html").write_text(legacy.render(data))
    (out/"communication.json").write_text(json.dumps({cfg["id"]:{f["id"]:trace.static_cost(p,cfg,f) for f in p["flows"]} for cfg in p["configurations"]},indent=2)+"\n")
