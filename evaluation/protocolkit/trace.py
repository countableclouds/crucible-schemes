"""Execute typed flows, then independently reconstruct their numeric receipts."""
from __future__ import annotations
from collections import Counter
from datetime import datetime,timezone
from fractions import Fraction
import json
from pathlib import Path
from kemkit import contract as c,native as old
from . import model,native
from .model import require

def archived(p):
    return {k:({a:b for a,b in v.items() if a!="root"} if k=="base" else v) for k,v in p.items() if k!="root"}

def digest_check(obj):
    require(obj.get("sha256")==c.digest({k:v for k,v in obj.items() if k!="sha256"}),"Receipt/build payload digest mismatch")

def check_build(b,p,local=False):
    digest_check(b)
    require(b["format"]=="crucible-protocol-build-v1" and b["protocol_id"]==p["protocol_id"] and b["sources"]==native.sources(),"Build uses another protocol or producer revision; audit using the matching frozen kit")
    require(b["table_sha256"]==__import__("hashlib").sha256(native.table(p).encode()).hexdigest(),"Compiled interface table differs from declaration")
    if local:
        require(c.file_hash(b["binary"])==b["binary_sha256"],"Native binary changed")
        for path,sha in b["compiler_dependencies"].items(): require(c.file_hash(path)==sha,"Compiled source/header changed: "+path)
        for item in b["libraries"]: require(c.file_hash(item["path"])==item["sha256"],"Linked library changed")

def execute(p,b,cfg,flow):
    values={};events=[]
    for s in flow["steps"]:
        kind=s["kind"];e={"step":s["id"],"status":"complete"}
        if kind=="call":
            if not all(v in values for v in s["inputs"].values()): e["status"]="not-run";e.update(outcome=None,metadata=None)
            else:
                result,outputs=native.invoke(p,b,cfg,s["operation"],{k:values[v] for k,v in s["inputs"].items()});e.update(result)
                for k,v in outputs.items(): values[s["outputs"][k]]=v
        elif kind=="artifact":
            values[s["value"]]=c.local_file(p["root"],s["path"]).read_bytes();e["bytes"]=len(values[s["value"]])
        elif kind in ("send","cached"):
            e["bytes"]=len(values[s["value"]]) if s["value"] in values and kind=="send" else 0
            if s["value"] not in values: e["status"]="not-run"
        else:
            if s["left"] not in values or s["right"] not in values: e.update(status="not-run",equal=None)
            else: e["equal"]=values[s["left"]]==values[s["right"]];e["status"]="complete" if e["equal"] else "failed"
        events.append(e)
    # Python's orchestration is not a production secret-storage implementation.
    # It releases private values here; no object bytes/digests go into a receipt.
    return events

def static_cost(p,cfg,flow):
    by_category={};edges=[];lo=0;hi=0;exact=0;maximum_kind="finite"
    artifacts={s["value"]:next(x["bytes"] for x in p["inventory"] if x["path"]==s["path"]) for s in flow["steps"] if s["kind"]=="artifact"}
    for s in flow["steps"]:
        if s["kind"]!="send": continue
        typ=flow["value_types"][s["value"]];r=cfg["lengths"][typ]
        bounds=(artifacts[s["value"]],)*3 if s["value"] in artifacts else (r["minimum"],r["maximum"],r["exact"])
        category=p["manifest"]["types"][typ]["category"]
        edges.append({"step":s["id"],"from":s["from"],"to":s["to"],"channel":s["channel"],"category":category,"type":typ,"minimum":bounds[0],"maximum":bounds[1],"exact":bounds[2]})
        lo=None if lo is None or bounds[0] is None else lo+bounds[0]
        hi=None if hi is None or bounds[1] is None else hi+bounds[1]
        exact=None if exact is None or bounds[2] is None else exact+bounds[2]
        if bounds[1] is None: maximum_kind="unknown" if r["maximum_kind"]=="unknown" or maximum_kind=="unknown" else "unbounded"
        old_value=by_category.get(category,0);by_category[category]=None if old_value is None or bounds[2] is None else old_value+bounds[2]
    return {"exact":exact,"minimum":lo,"maximum":hi,"maximum_kind":maximum_kind,"exchanges":flow["exchanges"],"exact_per_exchange":None if exact is None else {"numerator":exact,"denominator":flow["exchanges"]},"by_category_exact":by_category,"transfers":edges,"cache_preconditions":[s["precondition"] for s in flow["steps"] if s["kind"]=="cached"]}

def check_events(p,cfg,flow,events):
    require(len(events)==len(flow["steps"]),"Missing or extra trace steps")
    values={};total=0;categories=Counter();calls={};complete=True
    for s,e in zip(flow["steps"],events):
        require(e.get("step")==s["id"] and e.get("status") in ("complete","failed","not-run"),"Trace order/status mismatch")
        kind=s["kind"]
        if kind=="call":
            c.exact_keys(e,{"step","status","outcome","metadata"});ready=all(v in values for v in s["inputs"].values())
            if not ready: require(e["status"]=="not-run" and e["metadata"] is None and e["outcome"] is None,"Executed dependent call without inputs")
            else:
                require(e["status"]!="not-run","Ready operation was silently skipped")
                o=e["outcome"];c.exact_keys(o,{"status","wall_seconds","exit_code"})
                require(o["status"] in ("complete","error","timeout") and type(o["wall_seconds"]) in (float,int) and 0<=o["wall_seconds"]<3600 and (o["exit_code"] is None or type(o["exit_code"]) is int),"Invalid worker outcome")
                m=e["metadata"];op=p["manifest"]["operations"][s["operation"]]
                if m is not None: native.metadata(m,op,cfg)
                success=o["status"]=="complete" and o["exit_code"]==0 and m is not None and m["status"]==0
                require((e["status"]=="complete")==success,"Call outcome differs from numeric evidence")
                if success:
                    for (arg,typ),length in zip(sorted(op["outputs"].items()),m["lengths"]):
                        require(c.check_length(cfg["lengths"][typ],length),"Output length violates encoding rule")
                        values[s["outputs"][arg]]=length
            calls[s["id"]]=e
        elif kind=="artifact":
            c.exact_keys(e,{"step","status","bytes"});n=next(x["bytes"] for x in p["inventory"] if x["path"]==s["path"])
            require(e["status"]=="complete" and type(e["bytes"]) is int and e["bytes"]==n,"Artifact trace differs from file inventory");values[s["value"]]=n
        elif kind in ("send","cached"):
            c.exact_keys(e,{"step","status","bytes"});ready=s["value"] in values
            expected=values[s["value"]] if ready and kind=="send" else 0
            require(e["status"]==("complete" if ready else "not-run") and type(e["bytes"]) is int and e["bytes"]==expected,"Transfer bytes differ from the actual producer output")
            if kind=="send": total+=expected;categories[p["manifest"]["types"][flow["value_types"][s["value"]]]["category"]]+=expected
        else:
            c.exact_keys(e,{"step","status","equal"});ready=s["left"] in values and s["right"] in values
            require((not ready and e["equal"] is None and e["status"]=="not-run") or (ready and type(e["equal"]) is bool and e["status"]==("complete" if e["equal"] else "failed")),"Agreement outcome mismatch")
            if e["equal"] is True: require(values[s["left"]]==values[s["right"]],"Equal secret outputs cannot have different lengths")
        complete &= e["status"]=="complete"
    return {"complete":complete,"bytes":total,"by_category":dict(categories),"calls":calls}

def collect(p,b,trials=30):
    require(type(trials) is int and 2<=trials<=1000,"Use 2–1000 complete-flow attempts per configuration/scenario")
    check_build(b,p,True);started=datetime.now(timezone.utc).isoformat();attempts=[]
    environment=old.host()
    for trial in range(trials):
        for cfg in p["configurations"]:
            for flow in p["flows"]:
                attempts.append({"configuration":cfg["id"],"flow":flow["id"],"trial":trial,"events":execute(p,b,cfg,flow)})
    check_build(b,p,True);require(model.load(p["root"])["protocol_id"]==p["protocol_id"],"Package changed during measurement")
    result={"format":"crucible-protocol-run-v1","package":archived(p),"build":b,"profile":c.strict_json(native.HERE/"profile.json"),"environment":environment,"trials":trials,"attempts":attempts,"started_at":started,"finished_at":datetime.now(timezone.utc).isoformat()}
    result["sha256"]=c.digest(result);validate(result);return result

def validate(r,local=False):
    c.exact_keys(r,{"format","package","build","profile","environment","trials","attempts","started_at","finished_at","sha256"});digest_check(r)
    require(r["format"]=="crucible-protocol-run-v1","Unknown receipt format");p=model.embedded(r["package"]);check_build(r["build"],p,local)
    require(r["profile"]==c.strict_json(native.HERE/"profile.json"),"Measurement profile differs from producer")
    n=r["trials"];require(type(n) is int and 2<=n<=1000,"Invalid sampling plan")
    schedule=[(cfg["id"],flow["id"],i) for i in range(n) for cfg in p["configurations"] for flow in p["flows"]]
    require(len(r["attempts"])==len(schedule),"Missing or extra complete-flow attempts")
    configs={x["id"]:x for x in p["configurations"]};flows={x["id"]:x for x in p["flows"]};group={}
    for a,pos in zip(r["attempts"],schedule):
        c.exact_keys(a,{"configuration","flow","trial","events"});require((a["configuration"],a["flow"],a["trial"])==pos,"Attempt schedule differs from declared plan")
        checked=check_events(p,configs[pos[0]],flows[pos[1]],a["events"]);group.setdefault((pos[0],pos[1]),[]).append(checked)
    result={}
    for (config,flow),attempts in group.items():
        complete=all(a["complete"] for a in attempts);cost=static_cost(p,configs[config],flows[flow]);calls={}
        for step in flows[flow]["steps"]:
            if step["kind"]!="call": continue
            rows=[a["calls"][step["id"]] for a in attempts];ok=complete and all(e["status"]=="complete" for e in rows)
            calls[step["id"]]={"operation":step["operation"],"complete":ok,"statuses":dict(Counter(e["status"] for e in rows)),"duration_ns":old.stats([e["metadata"]["duration_ns"] for e in rows]) if ok else None,
                               "init_ns":old.stats([e["metadata"]["init_ns"] for e in rows]) if ok else None,"rss_peak_bytes":max(e["metadata"]["rss_peak_bytes"] for e in rows) if ok else None,
                               "rss_before_bytes":max(e["metadata"]["rss_before_bytes"] for e in rows) if ok else None,"io_capacity_bytes":rows[0]["metadata"]["io_capacity_bytes"] if ok else None}
        totals=[a["bytes"] for a in attempts];stats=old.stats(totals) if complete else None
        if stats:
            mean=Fraction(sum(totals),len(totals));stats["mean_exact"]={"numerator":mean.numerator,"denominator":mean.denominator}
            require(cost["exact"] is None or all(x==cost["exact"] for x in totals),"Execution disagrees with declared exact communication cost")
        result.setdefault(config,{})[flow]={"complete":complete,"planned":n,"successful":sum(a["complete"] for a in attempts),"declared":cost,"observed_bytes":stats,"attempt_bytes":totals,"calls":calls}
    return result
