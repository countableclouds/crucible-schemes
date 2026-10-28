"""Read-only package validation and bounded integer encoding formulas.

Loading a package never imports its code, executes a command or contacts a URL.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

FORMAT="crucible-kem-package-draft-1"
FIELDS=("public_key","private_key","ciphertext","shared_secret")
OPERATIONS=("keygen","encapsulate","decapsulate")
MAX_BUFFER=64*1024*1024
SLUG=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}\Z")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def digest(value): return hashlib.sha256(canonical(value)).hexdigest()
def file_hash(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def json_data(data):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result: raise ValueError(f"Duplicate JSON field: {k}")
            result[k]=v
        return result
    return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def strict_json(path,limit=2_000_000):
    if Path(path).stat().st_size>limit: raise ValueError("JSON exceeds the local inspection limit")
    return json_data(Path(path).read_bytes())


def exact_keys(obj,required,optional=()):
    if not isinstance(obj,dict) or set(required)-obj.keys() or obj.keys()-set(required)-set(optional):
        raise ValueError(f"Expected fields {sorted(required)}; optional {sorted(optional)}")


def string(value,label):
    if not isinstance(value,str) or not value.strip() or len(value)>12000 or "\0" in value: raise ValueError(f"Invalid {label}")
    return value


def slug(value):
    if not isinstance(value,str) or not SLUG.fullmatch(value): raise ValueError("Identifiers use letters, digits, dots, dashes and underscores")
    return value


def relative_path(relative):
    if not isinstance(relative,str) or "\\" in relative: raise ValueError("Expected a package-relative POSIX path")
    p=PurePosixPath(relative)
    if p.is_absolute() or not p.parts or any(x in (".","..") for x in p.parts) or str(p)!=relative: raise ValueError("Noncanonical or escaping package path")
    return p


def local_file(root,relative):
    p=relative_path(relative)
    candidate=root.joinpath(*p.parts)
    if not candidate.resolve().is_relative_to(root.resolve()) or any(root.joinpath(*p.parts[:i]).is_symlink() for i in range(1,len(p.parts)+1)) or not candidate.is_file():
        raise ValueError(f"Missing, symlinked or escaping package file: {relative}")
    if candidate.stat().st_size>128*1024*1024: raise ValueError("Package file exceeds local inspection limit")
    return candidate


def integer_formula(expr,parameters,depth=0):
    if depth>24: raise ValueError("Encoding formula is too deep")
    if type(expr) is int: result=expr
    elif isinstance(expr,dict) and len(expr)==1:
        op,args=next(iter(expr.items()))
        if op=="param":
            if not isinstance(args,str) or args not in parameters or type(parameters[args]) is not int: raise ValueError("Formula requires a declared integer parameter")
            result=parameters[args]
        else:
            if not isinstance(args,list) or not 1<=len(args)<=16: raise ValueError("Formula operands must be a bounded list")
            v=[integer_formula(a,parameters,depth+1) for a in args]
            if op=="add": result=sum(v)
            elif op=="mul":
                result=1
                for x in v:
                    result*=x
                    if result.bit_length()>4096: raise ValueError("Integer formula exceeds precision budget")
            elif op=="sub" and len(v)==2: result=v[0]-v[1]
            elif op=="ceil_div" and len(v)==2 and v[0]>=0 and v[1]>0: result=(v[0]+v[1]-1)//v[1]
            elif op=="bit_length" and len(v)==1 and v[0]>=0: result=v[0].bit_length()
            elif op=="max": result=max(v)
            elif op=="min": result=min(v)
            else: raise ValueError("Unsupported encoding operator or operands")
    else: raise ValueError("Encoding formulas accept integer constants and bounded operators, not executable text")
    if type(result) is not int or result.bit_length()>4096: raise ValueError("Invalid integer formula result")
    return result


def length_rule(rule,parameters):
    if not isinstance(rule,dict): raise ValueError("Encoding rule must be an object")
    if rule.get("kind")=="unknown":
        exact_keys(rule,{"kind","reason"}); string(rule["reason"],"missing length explanation")
        return {"kind":"unknown","exact":None,"minimum":None,"maximum":None,"capacity":None}
    if rule.get("kind")=="fixed":
        exact_keys(rule,{"kind","bytes"})
        value=integer_formula(rule["bytes"],parameters)
        if value<0: raise ValueError("Negative encoded length")
        return {"kind":"fixed","exact":value,"minimum":value,"maximum":value,"capacity":value}
    exact_keys(rule,{"kind","minimum","maximum","capacity_bytes","rule","distribution"})
    if rule["kind"]!="variable": raise ValueError("Unknown encoding kind")
    lo=integer_formula(rule["minimum"],parameters)
    hi=integer_formula(rule["maximum"],parameters) if rule["maximum"] is not None else None
    cap=integer_formula(rule["capacity_bytes"],parameters)
    if lo<0 or cap<lo or (hi is not None and (hi<lo or cap>hi)): raise ValueError("Inconsistent variable-length bounds/capacity")
    string(rule["rule"],"length rule"); string(rule["distribution"],"length distribution")
    return {"kind":"variable","exact":None,"minimum":lo,"maximum":hi,"capacity":cap}


def describe(source,file_info):
    manifest=json_data(source)
    exact_keys(manifest,{"format","scheme","parameter_domain","configurations","encodings","implementation","claims","evidence"})
    if manifest["format"]!=FORMAT: raise ValueError("Unsupported package version")
    scheme=manifest["scheme"]; exact_keys(scheme,{"id","name","revision","specification"})
    slug(scheme["id"]); slug(scheme["revision"]); string(scheme["name"],"scheme name")
    paths={"scheme.json",str(relative_path(scheme["specification"]))}
    domain=manifest["parameter_domain"]
    if not isinstance(domain,dict) or len(domain)>128: raise ValueError("Invalid parameter domain")
    for name,definition in domain.items():
        slug(name); exact_keys(definition,{"type"},{"minimum","maximum","values"})
        if definition["type"] not in ("integer","string","boolean"): raise ValueError("Parameter type unsupported")
        for limit in ("minimum","maximum"):
            if limit in definition and (definition["type"]!="integer" or type(definition[limit]) is not int): raise ValueError("Invalid parameter bound")
        if definition.get("minimum",0)>definition.get("maximum",definition.get("minimum",0)): raise ValueError("Reversed parameter bounds")
        if "values" in definition and (not isinstance(definition["values"],list) or not definition["values"]): raise ValueError("Empty parameter choices")
    configs=manifest["configurations"]
    if not isinstance(configs,list) or not 1<=len(configs)<=100: raise ValueError("Declare 1–100 exact configurations")
    if set(manifest["encodings"])!=set(FIELDS): raise ValueError("Declare all public/private/ciphertext/shared-secret encodings")
    seen=set(); planned=[]
    for c in configs:
        exact_keys(c,{"id","label","parameters"}); slug(c["id"]); string(c["label"],"configuration label")
        if c["id"] in seen: raise ValueError("Duplicate configuration")
        seen.add(c["id"])
        if not isinstance(c["parameters"],dict) or set(c["parameters"])!=set(domain): raise ValueError("Configuration parameters differ from domain")
        for name,value in c["parameters"].items():
            d=domain[name]; expected={"integer":int,"string":str,"boolean":bool}[d["type"]]
            if type(value) is not expected: raise ValueError(f"Wrong type for {name}")
            if type(value) is int and (value.bit_length()>4096 or value<d.get("minimum",value) or value>d.get("maximum",value)): raise ValueError("Parameter outside domain")
            if type(value) is str: string(value,"parameter")
            if "values" in d and value not in d["values"]: raise ValueError("Parameter outside choices")
        rules={name:length_rule(rule,c["parameters"]) for name,rule in manifest["encodings"].items()}
        runnable=all(v["capacity"] is not None and 0<=v["capacity"]<=MAX_BUFFER for v in rules.values()) and rules["shared_secret"]["capacity"]>0
        planned.append({**c,"parameters_sha256":digest(c["parameters"]),"lengths":rules,"runnable_lengths":runnable})
    imp=manifest["implementation"]
    exact_keys(imp,{"adapter","sources","label","private_key_representation","randomness","setup"})
    for label in ("label","private_key_representation","randomness"): string(imp[label],label)
    if not isinstance(imp["sources"],list) or len(imp["sources"])>64: raise ValueError("Invalid implementation source list")
    paths.update(str(relative_path(p)) for p in [imp["adapter"],*imp["sources"]])
    setup=imp["setup"]; exact_keys(setup,{"kind","artifacts","description"})
    if setup["kind"] not in ("none","fixed-public","generated","unspecified"): raise ValueError("Unknown setup type")
    string(setup["description"],"setup description")
    if not isinstance(setup["artifacts"],list) or len(setup["artifacts"])>64: raise ValueError("Invalid setup inventory")
    artifacts=[]
    for a in setup["artifacts"]:
        exact_keys(a,{"path","delivery"})
        if a["delivery"] not in ("built-in","once-per-recipient","per-key","per-encapsulation"): raise ValueError("Declare setup artifact delivery frequency")
        path=str(relative_path(a["path"])); paths.add(path)
        info=file_info(path)
        artifacts.append({**a,"bytes":info["bytes"],"sha256":info["sha256"]})
    if setup["kind"]=="none" and artifacts: raise ValueError("Setup cannot be none with public artifacts")
    exact_keys(manifest["claims"],{"security","correctness","assumptions","side_channels"})
    for k,v in manifest["claims"].items(): string(v,k)
    exact_keys(manifest["evidence"],{"known_answer_tests","analysis"})
    for entries in manifest["evidence"].values():
        if not isinstance(entries,list) or len(entries)>64: raise ValueError("Invalid evidence list")
        paths.update(str(relative_path(p)) for p in entries)
    inventory=[file_info(p) for p in sorted(paths)]
    return {"manifest":manifest,"manifest_source":source,"package_id":digest(inventory),"inventory":inventory,
            "configurations":planned,"setup_artifacts":artifacts,
            "native_supported":setup["kind"] in ("none","fixed-public")}


def load(root):
    root=Path(root).resolve(); path=local_file(root,"scheme.json")
    if path.stat().st_size>2_000_000: raise ValueError("Manifest too large")
    def info(name):
        p=local_file(root,name)
        return {"path":name,"sha256":file_hash(p),"bytes":p.stat().st_size}
    return {"root":root,**describe(path.read_bytes().decode("utf-8"),info)}


def embedded(package):
    """Recompute the parsed contract from archived bytes and file hashes."""
    inventory=package["inventory"]; files={}
    for item in inventory:
        exact_keys(item,{"path","sha256","bytes"}); relative_path(item["path"])
        if item["path"] in files or type(item["bytes"]) is not int or not 0<=item["bytes"]<=128*1024*1024 or not re.fullmatch(r"[0-9a-f]{64}",item["sha256"]): raise ValueError("Invalid file inventory")
        files[item["path"]]=item
    raw=package["manifest_source"].encode()
    if hashlib.sha256(raw).hexdigest()!=files["scheme.json"]["sha256"] or len(raw)!=files["scheme.json"]["bytes"]: raise ValueError("Embedded manifest hash mismatch")
    expected=describe(package["manifest_source"],lambda name:files[name])
    if expected!=package: raise ValueError("Embedded contract differs from declared files")
    return expected


def check_length(rule,value):
    return rule["kind"]!="unknown" and type(value) is int and value>=rule["minimum"] and (rule["maximum"] is None or value<=rule["maximum"]) and value<=rule["capacity"]
