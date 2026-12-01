#!/usr/bin/env python3
"""Audit evidence and export parameter-indexed resource records for the website."""
from collections import defaultdict
from copy import deepcopy
from functools import lru_cache
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
from crucible_schemes import catalogue as c
from crucible_schemes.evidence import audit_run,audit_package_binding,json_from
from crucible_schemes.memory import audit as audit_memory
from crucible_schemes.stack import audit as audit_stack
from crucible_schemes.implementations import archived as archived_implementation,registry
from crucible_schemes.runners import kit
from crucible_schemes.reference_memory import usable_ram_bytes, check_reference_memory


@lru_cache(maxsize=None)
def platform_context(directory, evidence_root, link_root):
    """Preserve separately declared physical-host context without calling it attested."""
    for parent in (directory, *directory.parents):
        if not parent.is_relative_to(evidence_root):
            break
        path = parent / "platform.json"
        if path.is_file():
            declaration = c.read(path)
            if declaration.get("format") != "crucible-platform-context-v1":
                raise ValueError("Unknown platform context format")
            return {"record": str(path.relative_to(link_root)),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "declaration": declaration}
    return None


def portable(value):
    # JSON numbers above the exact JavaScript integer range become explicit values.
    if type(value) is int and abs(value)>2**53-1:return {"type":"integer","decimal":str(value)}
    if isinstance(value,list):return [portable(x) for x in value]
    if isinstance(value,dict):return {k:portable(v) for k,v in value.items()}
    return value


def comparison_environment(environment, reference_profile=None):
    """A sampled clock speed is an observation, not a different machine policy.

    Keep CPU identity, architecture, OS, affinity and frequency-control policy.
    The untouched environment remains in every raw receipt; snapshots are also
    exposed separately in the graph projection.
    """
    profile=deepcopy(environment)
    observed={}
    if "cpu MHz" in profile.get("hardware",{}):
        observed["cpu_mhz_snapshot"]=profile["hardware"].pop("cpu MHz")
    if reference_profile is not None and "memory" in reference_profile and profile.get("os")=="Linux":
        if (reference_profile.get("format")!="crucible-reference-machine-v1"
                or reference_profile.get("sha256")!=c.digest({k:v for k,v in reference_profile.items() if k!="sha256"})
                or not reference_profile.get("machine",{}).get("memory_topology")):
            raise ValueError("Reference memory normalization requires a bound memory-topology profile")
        value=usable_ram_bytes(profile.get("memory"))
        check_reference_memory(reference_profile,value)
        observed["usable_ram_bytes"]=value
        del profile["memory"]
    return profile,observed


def build(output, *, selections=None, evidence_root=None, link_root=None, metadata=None):
    """Read-only audit and projection for a catalogue or one evaluation bundle.

    A selection pins the construction, exact configurations, route and available
    implementation snapshots. Evidence paths are always relative to link_root.
    """
    output=Path(output);evidence_root=Path(evidence_root or ROOT/"evidence")
    link_root=Path(link_root or ROOT)
    if selections is None:
        selections=[]
        for item in c.validate_all():
            definition=c.construction(item["scheme"],item["release"])
            index,snapshots=registry(definition)
            route=c.read(ROOT/f"schemes/{item['scheme']}/constructions/{item['release']}/stages.json")
            selections.append({"definition":definition,"configurations":definition["configurations"],
                "route":route,"implementations":list(snapshots.values()),"default":index["default"],
                "definition_path":f"schemes/{item['scheme']}/constructions/{item['release']}/definition.json"})
    coverage=[{"scheme":s["definition"]["scheme"],"release":s["definition"]["release"],
               "configurations":len(s["configurations"]),"stages":len(s["route"]["stages"])} for s in selections]
    by_construction={(s["definition"]["scheme"],s["definition"]["release"]):s for s in selections}
    timings=defaultdict(list);memory=defaultdict(list);stacks=defaultdict(list)
    contract,_,_=kit("serialized-native-honest-v2")
    runs=[];implementations={};implementation_catalogue={}
    def implementation_of(package,definition):
        snapshot=archived_implementation(package,c.read(package["root"]/"specification.txt"),definition)
        key=c.digest(snapshot);implementations[key]=snapshot
        return {"id":snapshot["id"],"sha256":key}
    for item in coverage:
        selection=by_construction[item["scheme"],item["release"]]
        snapshots={s["id"]:s for s in selection["implementations"]}
        for snapshot in snapshots.values():implementations[c.digest(snapshot)]=snapshot
        default=selection["default"]
        implementation_catalogue[item["scheme"]+"/"+item["release"]]={"default":c.digest(snapshots[default]) if default else None,
            "implementations":[c.digest(s) for s in snapshots.values()]}
    for path in sorted((evidence_root/"runs").rglob("record.json")):
        check=audit_run(path);record=c.read(path);receipt=json_from(path.parent/"receipt.json")
        context=platform_context(path.parent,evidence_root,link_root)
        environment,observed= comparison_environment(receipt["environment"],(context or {}).get("declaration",{}).get("reference_profile"))
        ref=str(path.relative_to(link_root));comparison={"method":receipt["profile"],"environment":environment,"sampling":receipt["sampling"],"compiler":receipt["build"]["compiler"]}
        if context is not None:comparison["platform_context"]=context
        contract,native,_=kit(receipt["profile"]["id"])
        implementation=implementation_of(contract.load(path.parent/"package"),c.construction(record["scheme"],record["release"]))
        first={}
        for op in ("keygen","encapsulate","decapsulate"):
            events=[e for a in receipt["timing_attempts"] for e in a["events"] if e.get("phase")=="first-call" and e.get("operation")==op]
            good=len(events)==receipt["sampling"]["workers"] and all(e["status"]==0 and e["lengths_valid"] and e["agreement"] is not False for e in events)
            first[op]={"complete":good,"duration_ns":native.stats([e["duration_ns"] for e in events]) if good else None}
        timings[record["configuration"]].append({"record":ref,"status":check["status"],"comparison_profile":c.digest(comparison),
            "platform_identified":receipt["environment"]["identified"],"profile":comparison,
            "implementation":implementation,"build_sha256":receipt["build"]["sha256"],"package_id":record["package_id"],
            "computation":record["summary"][record["configuration"]]["computation"],
            "first_call":first,
            "initialization_ns":[a["events"][0]["duration_ns"] for a in receipt["timing_attempts"] if a["events"] and a["events"][0]["event"]=="setup"],
            "clock_observations":[e for a in receipt["timing_attempts"] for e in a["events"] if e["event"]=="clock"],
            "memory_components":record["summary"][record["configuration"]]["memory"],"executable_footprint":record["executable_footprint"],
            "verification":record["verification"],"conformance":record["conformance"]})
        runs.append({"path":ref,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),**check})
        if observed:timings[record["configuration"]][-1]["environment_observations"]=observed
    paths=list(evidence_root.rglob("memory.json"))+list(evidence_root.rglob("memory.json.gz"))
    for path in sorted(paths):
        audit_memory(path);record=json_from(path)
        package_path=path.parent.parent/"package"
        package=contract.load(package_path)
        selected=audit_package_binding(package,c.read(package_path/"specification.txt"))
        implementation=implementation_of(package,c.construction(package["manifest"]["scheme"]["id"],package["manifest"]["scheme"]["revision"]))
        if package["package_id"]!=record["package_id"] or record["configurations"]!=[selected["id"]]:
            raise ValueError("Memory trace does not match its archived package")
        for config in record["configurations"]:
            rows=[x for x in record["attempts"] if x["configuration"]==config]
            by_op={op:{"planned":record["trials"],"measured":sum(x["status"]=="measured" for x in rows if x["operation"]==op),
                       "max_observed_bytes":max((x["summary"]["observed_peak_bytes"] for x in rows if x["operation"]==op and x["status"]=="measured"),default=None)} for op in ("keygen","encapsulate","decapsulate")}
            context=platform_context(path.parent,evidence_root,link_root)
            environment,observed=comparison_environment(record["environment"],(context or {}).get("declaration",{}).get("reference_profile"))
            comparison={"profile":record["profile"],"environment":environment,"instrument":record["instrument"],"compiler":record["build"]["compiler"],"trials":record["trials"],"platform_context":context}
            memory[config].append({"record":str(path.relative_to(link_root)),"profile":record["profile"],"environment":environment,
                "instrument":record["instrument"],"comparison_profile":c.digest(comparison),"platform_context":context,
                "compiler":record["build"]["compiler"],"trials":record["trials"],"operations":by_op,
                "implementation":implementation,"build_sha256":record["build"]["sha256"],"package_id":record["package_id"]})
            if observed:memory[config][-1]["environment_observations"]=observed
    for path in sorted(list(evidence_root.rglob("stack.json"))+list(evidence_root.rglob("stack.json.gz"))):
        checked=audit_stack(path);record=json_from(path)
        package=contract.load(path.parent.parent/"package")
        implementation=implementation_of(package,c.construction(package["manifest"]["scheme"]["id"],package["manifest"]["scheme"]["revision"]))
        context=platform_context(path.parent,evidence_root,link_root)
        environment,observed=comparison_environment(record["environment"],(context or {}).get("declaration",{}).get("reference_profile"))
        comparison={"profile":record["profile"],"environment":environment,"trials":record["trials"],"compiler":record["build"]["base_build"]["compiler"],"platform_context":context}
        stacks[record["configurations"][0]].append({"record":str(path.relative_to(link_root)),"profile":record["profile"],"environment":environment,
            "comparison_profile":c.digest(comparison),"operations":checked["operations"],"trials":record["trials"],
            "compiler":record["build"]["base_build"]["compiler"],"platform_context":context,
            "implementation":implementation,"build_sha256":record["build"]["base_build"]["sha256"],"package_id":record["package_id"]})
        if observed:stacks[record["configurations"][0]][-1]["environment_observations"]=observed
    rows=[];table=[]
    for item in coverage:
        selection=by_construction[item["scheme"],item["release"]];d=selection["definition"];observed=0;mem=0;mem_attempted=0;standard=0;rss=0;stack_count=0
        for config in selection["configurations"]:
            point=c.costs(d,config);point["native_evidence"]=timings.get(config["id"],[]);point["memory_evidence"]=memory.get(config["id"],[])
            point["stack_evidence"]=stacks.get(config["id"],[])
            point["definition"]=selection["definition_path"]
            observed+=any(x["status"]=="measured" for x in point["native_evidence"])
            standard+=any(x["status"]=="measured" and x["platform_identified"] and x["profile"]["method"]["id"] in ("serialized-native-honest-v2","serialized-native-honest-v3")
                and x["profile"]["sampling"]=={"workers":5,"warmups":3,"trials":20,"memory_trials":5} for x in point["native_evidence"])
            rss+=any(all(x["memory_components"][op+":rss"]["complete"] for op in ("keygen","encapsulate","decapsulate")) for x in point["native_evidence"])
            mem_attempted+=bool(point["memory_evidence"])
            mem+=any(all(o["measured"]==o["planned"] for o in x["operations"].values()) for x in point["memory_evidence"])
            stack_count+=any(all(o["measured"]==o["planned"] for o in x["operations"].values()) for x in point["stack_evidence"])
            rows.append(point)
        table.append({**item,"native_configurations_measured":observed,"standard_native_configurations_measured":standard,
            "rss_configurations_measured":rss,"wide_stack_configurations_measured":stack_count,"massif_configurations_attempted":mem_attempted,"massif_configurations_measured":mem})
    export={"format":"crucible-resource-catalogue-v1","integer_encoding":"Integers beyond 2^53-1 are objects with type=integer and exact decimal text",
        "comparison_profile_policy":"recorded-environment-v2: instantaneous cpu MHz is retained as an observation; CPU identity and frequency-control policy remain in the comparison identity",
        "coverage":table,"configurations":rows,"native_runs":runs,"implementations":implementations,"implementation_catalogue":implementation_catalogue,
        "limitations":["Timing records retain their exact sampling and host conditions; a common method does not imply equal security or optimization effort",
                       "Correctness entries are scoped claims, not inferred from benchmarking","Memory quantities retain distinct scopes; total working RAM is not fabricated",
                       "Side-channel resistance is outside this evaluation baseline"]}
    if metadata is not None:
        export.update(metadata)
        export["routes"]=[{"scheme":s["definition"]["scheme"],"release":s["definition"]["release"],
                           "sha256":c.digest(s["route"]),"stages":s["route"]["stages"]} for s in selections]
    (output/"resources.json").write_text(json.dumps(portable(export),indent=2,sort_keys=True)+"\n")
    lines=["# Coverage of the current packages","","Automatically derived from audited records. Counts refer to exact parameter configurations with at least one qualifying implementation record; they do not assert coverage for every registered implementation. Select an implementation and profile in the dashboard to see its actual coverage.","",
           "| Scheme | Construction | Configurations | Native observed | Standard v2 plan | Process RSS | 8 MiB stack probe | Complete heap + stack |","|---|---|---:|---:|---:|---:|---:|---:|"]
    lines += [f"| {x['scheme']} | {x['release']} | {x['configurations']} | {x['native_configurations_measured']} | {x['standard_native_configurations_measured']} | {x['rss_configurations_measured']} | {x['wide_stack_configurations_measured']} | {x['massif_configurations_measured']} |" for x in table]
    lines += ["","Communication is declared for all configurations. Native measurements cross-check actual serialized lengths for the measured implementations. Complete private-key encodings are also specified, including research RSA certificates and EC context tags; private keys are storage, not transmitted messages.","",
              "Native pilots: two workers, one warmup and three measured sequences per worker, plus separate memory attempts. These establish pipeline coverage; they are not controlled performance rankings.","",
              "The standard v2 plan uses five workers, three warmups, twenty measured sequences per worker (100 per operation), and five separate native memory trials. Platform conditions remain part of each comparison. Failed or incomplete instrumented attempts are retained and do not count as complete heap + stack coverage.","",
              "Heap + stack results use the separately identified Linux Massif profile. Static storage, mappings, allocator effects and snapshot limits prevent labeling this an exact total-RAM requirement. Whole-process RSS and stack-watermark observations remain available in native receipts.","",
              "Correctness claims and their assumptions are preserved. No numerical security estimate or negligible correctness-failure bound is inferred from these runs."]
    if any(x["profile"]["method"]["id"]=="serialized-native-honest-v3" for values in timings.values() for x in values):
        lines=[line.replace("Standard v2 plan", "Standard v2/v3 plan").replace("The standard v2 plan", "The standard v2/v3 sampling plan") for line in lines]
    (output/"COVERAGE.md").write_text("\n".join(lines)+"\n")
    return {"configurations":len(rows),"native_runs":len(runs),"native_configurations":sum(x["native_configurations_measured"] for x in table),"massif_configurations":len(memory),"output":str(output)}
