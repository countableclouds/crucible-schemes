"""Typed executable flows: local native calls, byte transfers and offline checks.

Reading a model executes no submitted code. Actual calls use the native runner.
The old scheme manifest remains the source of parameters and core encodings;
protocol.json adds explicit parties, setup inputs and the communication flow.
"""
from __future__ import annotations
from pathlib import Path
from kemkit import contract as c

FORMAT="crucible-executable-protocol-v1"
PUBLIC_CATEGORIES={"public-key","ciphertext","setup","auxiliary"}
STAGES={"setup","keygen","encapsulate","decapsulate","preparation"}


def require(condition,message):
    if not condition: raise ValueError(message)


def lengths(rule,parameters,base):
    if isinstance(rule,dict) and set(rule)=={"encoding"}:
        require(rule["encoding"] in c.FIELDS,"Unknown base encoding")
        result=dict(base[rule["encoding"]])
        result["maximum_kind"]="finite" if result["maximum"] is not None else "unknown"
        return result
    if isinstance(rule,dict) and rule.get("kind")=="variable":
        original=dict(rule);maximum_kind=original.pop("maximum_kind",None)
        require(maximum_kind in ("finite","unknown","unbounded"),"Variable encodings distinguish finite, unknown and unbounded maxima")
        require((maximum_kind=="finite")== (original.get("maximum") is not None),"Maximum kind differs from the declared bound")
        result=c.length_rule(original,parameters);result["maximum_kind"]=maximum_kind
        return result
    result=c.length_rule(rule,parameters,);result["maximum_kind"]="finite" if result["maximum"] is not None else "unknown"
    return result


def check_flow(model,flow):
    """Return a statically checked schedule with explicit ownership and arity."""
    c.exact_keys(flow,{"id","label","description","exchanges","steps"});c.slug(flow["id"])
    c.string(flow["label"],"flow label");c.string(flow["description"],"flow assumptions")
    require(type(flow["exchanges"]) is int and 1<=flow["exchanges"]<=1000,"Specify a finite exchange horizon")
    require(isinstance(flow["steps"],list) and 1<=len(flow["steps"])<=5000,"Flow must have 1–5000 steps")
    values={};steps=[];ids=set();checked=set();enc_secrets=set();dec_secrets=set();call_parties={}
    for s in flow["steps"]:
        require(isinstance(s,dict),"Expected flow step");kind=s.get("kind")
        c.slug(s.get("id"));require(s["id"] not in ids,"Repeated step identity");ids.add(s["id"])
        if kind=="call":
            c.exact_keys(s,{"id","kind","operation","party","inputs","outputs"})
            require(s["operation"] in model["operations"] and s["party"] in model["parties"],"Unknown operation or party")
            op=model["operations"][s["operation"]]
            call_parties[s["id"]]=s["party"]
            require(isinstance(s["inputs"],dict) and isinstance(s["outputs"],dict) and s["inputs"].keys()==op["inputs"].keys() and s["outputs"].keys()==op["outputs"].keys(),"Call arity differs from operation")
            for arg,var in s["inputs"].items():
                require(var in values and values[var]["type"]==op["inputs"][arg] and s["party"] in values[var]["holders"],"Party lacks a correctly typed input: "+str(var))
            for arg,var in s["outputs"].items():
                c.slug(var);require(var not in values,"A value may have only one producer")
                values[var]={"type":op["outputs"][arg],"holders":{s["party"]},"producer":s["id"]}
            if op["stage"] in ("encapsulate","decapsulate"):
                secrets={s["outputs"][arg] for arg,typ in op["outputs"].items() if model["types"][typ]["category"]=="shared-secret"}
                require(len(secrets)==1,"Each encapsulation/decapsulation returns one shared secret")
                (enc_secrets if op["stage"]=="encapsulate" else dec_secrets).update(secrets)
        elif kind=="artifact":
            c.exact_keys(s,{"id","kind","value","type","path","party","availability","reference"})
            c.slug(s["value"]);c.relative_path(s["path"]);c.string(s["reference"],"artifact provenance")
            require(s["party"] in model["parties"] and s["type"] in model["types"] and s["value"] not in values,"Invalid initial artifact")
            require(model["types"][s["type"]]["visibility"]=="public","Only public artifacts may be loaded from package files")
            require(s["availability"] in ("built-in-constant","provisioned"),"Declare why the artifact is present")
            # A provisioned item is present at its supplying party, not magically
            # present at consumers. Sends / explicit initial caches supply them.
            values[s["value"]]={"type":s["type"],"holders":{s["party"]},"producer":s["id"]}
        elif kind in ("send","cached"):
            required={"id","kind","value","from","to"}
            c.exact_keys(s,required|({"channel"} if kind=="send" else {"precondition"}))
            require(s["value"] in values,"Unknown transferred value")
            v=values[s["value"]]
            require(s["from"] in v["holders"] and s["to"] in model["parties"] and s["from"]!=s["to"],"Invalid transfer endpoints")
            typ=model["types"][v["type"]]
            if kind=="send":
                require(s["channel"] in ("public","protected-provisioning"),"Unknown channel scope")
                require(typ["visibility"]=="public" or s["channel"]=="protected-provisioning","Private values must not travel on a public channel")
                require(typ["category"]!="shared-secret","The KEM result is locally derived, not transmitted")
            else:
                c.string(s["precondition"],"initial-cache condition")
                require(typ["visibility"]=="public" and typ["category"] not in ("ciphertext","shared-secret"),"Cannot cache away fresh ciphertext or secret output")
            v["holders"].add(s["to"])
        elif kind=="check-equal":
            c.exact_keys(s,{"id","kind","left","right"})
            require(s["left"] in values and s["right"] in values and s["left"]!=s["right"],"Unknown or identical checked value")
            left,right=values[s["left"]],values[s["right"]]
            require(left["type"]==right["type"] and model["types"][left["type"]]["category"]=="shared-secret","Agreement checks compare distinct shared-secret outputs")
            pair={s["left"],s["right"]}
            require(len(pair&enc_secrets)==len(pair&dec_secrets)==1 and not pair&checked,"Each check pairs a fresh encapsulation result with a distinct decapsulation result")
            require(call_parties[left["producer"]]!=call_parties[right["producer"]],"Encapsulation and decapsulation belong to distinct parties")
            checked.update(pair)
        else: raise ValueError("Unknown flow instruction")
        steps.append(dict(s))
    require(len(enc_secrets)==len(dec_secrets)==flow["exchanges"] and checked==enc_secrets|dec_secrets,"Each declared exchange needs exactly one offline agreement check")
    return {**flow,"steps":steps,"value_types":{k:v["type"] for k,v in values.items()}}


def describe(base,source,file_info):
    m=c.json_data(source)
    c.exact_keys(m,{"format","parties","types","operations","backend","interface_claim","scope","flows","references"})
    require(m["format"]==FORMAT,"Unsupported protocol format")
    require(m["backend"] in ("ce-kem-v1","protocol-native-v1"),"Unsupported native API")
    require(isinstance(m["parties"],list) and 2<=len(m["parties"])<=16 and len(set(m["parties"]))==len(m["parties"]),"Declare distinct parties")
    for p in m["parties"]: c.slug(p)
    for key in ("interface_claim","scope"): c.string(m[key],key)
    require(isinstance(m["references"],list) and len(m["references"])<=32,"Invalid reference list")
    for ref in m["references"]:
        c.exact_keys(ref,{"title","url"});c.string(ref["title"],"reference title")
        require(isinstance(ref["url"],str) and ref["url"].startswith("https://") and len(ref["url"])<2000,"Expected an HTTPS reference")
    require(isinstance(m["types"],dict) and 4<=len(m["types"])<=64,"Declare bounded byte-object types")
    for name,t in m["types"].items():
        c.slug(name);c.exact_keys(t,{"visibility","category","codec","length"})
        require(t["visibility"] in ("public","private"),"Declare public/private object visibility")
        require(t["category"] in PUBLIC_CATEGORIES|{"private-key","private-state","shared-secret"},"Unknown object category")
        require((t["category"] in PUBLIC_CATEGORIES)==(t["visibility"]=="public"),"Object visibility differs from category")
        c.string(t["codec"],"complete byte encoding")
    require(isinstance(m["operations"],dict) and 3<=len(m["operations"])<=32,"Declare operations")
    for name,op in m["operations"].items():
        c.slug(name);c.exact_keys(op,{"stage","inputs","outputs","randomness","description"})
        require(op["stage"] in STAGES,"Unknown operation stage")
        for field in ("inputs","outputs"):
            require(isinstance(op[field],dict) and len(op[field])<=16,"Operation arity too large")
            for arg,typ in op[field].items(): c.slug(arg);require(typ in m["types"],"Unknown operation object type")
        require(op["outputs"],"Native operations must return explicit outputs/state")
        c.string(op["randomness"],"randomness source");c.string(op["description"],"complete operation scope")
    if m["backend"]=="ce-kem-v1":
        expected={"keygen":({},{"pk":"pk","sk":"sk"}),"encapsulate":({"pk":"pk"},{"ct":"ct","ss":"ss"}),"decapsulate":({"sk":"sk","ct":"ct"},{"ss":"ss"})}
        require(set(m["operations"])==set(expected),"Legacy bridge supports exactly three complete KEM operations")
        for op,(inputs,outputs) in expected.items():
            require(m["operations"][op]["inputs"]==inputs and m["operations"][op]["outputs"]==outputs and m["operations"][op]["stage"]==op,"Legacy ABI bindings must match the native functions")
        for typ,field in zip(("pk","sk","ct","ss"),c.FIELDS): require(m["types"][typ]["length"]=={"encoding":field},"Legacy ABI encoding differs from actual byte interface")
        require(base["manifest"]["implementation"]["setup"]["kind"]=="none","Legacy bridge has no explicit setup input; use the typed native API for setup")
    require(isinstance(m["flows"],list) and 1<=len(m["flows"])<=16,"Declare 1–16 finite communication scenarios")
    flows=[check_flow(m,f) for f in m["flows"]];require(len({f["id"] for f in flows})==len(flows),"Repeated scenario identity")
    files={"protocol.json":file_info("protocol.json")}
    for f in flows:
        for step in f["steps"]:
            if step["kind"]=="artifact": files[step["path"]]=file_info(step["path"])
    configurations=[]
    for config in base["configurations"]:
        rules={name:lengths(t["length"],config["parameters"],config["lengths"]) for name,t in m["types"].items()}
        for f in flows:
            for s in f["steps"]:
                if s["kind"]=="artifact": require(rules[s["type"]]["kind"]=="unknown" or c.check_length(rules[s["type"]],files[s["path"]]["bytes"]),"Artifact bytes differ from declared encoding")
        configurations.append({"id":config["id"],"label":config["label"],"parameters":config["parameters"],"lengths":rules})
    inventory=sorted(files.values(),key=lambda x:x["path"])
    identity={"base_package_id":base["package_id"],"files":inventory}
    return {"source":source,"manifest":m,"flows":flows,"configurations":configurations,"inventory":inventory,"base_package_id":base["package_id"],"protocol_id":c.digest(identity)}


def load(root):
    base=c.load(root);root=base["root"]
    def info(path):
        p=c.local_file(root,path)
        require(p.stat().st_size<=128*1024*1024,"Public artifact exceeds this package reader's file limit")
        return {"path":path,"sha256":c.file_hash(p),"bytes":p.stat().st_size}
    p=c.local_file(root,"protocol.json");require(p.stat().st_size<=2_000_000,"Protocol declaration too large")
    return {"root":root,"base":base,**describe(base,p.read_bytes().decode(),info)}


def embedded(p):
    import re
    base=c.embedded(p["base"]);files={}
    for x in p["inventory"]:
        c.exact_keys(x,{"path","sha256","bytes"});c.relative_path(x["path"])
        require(type(x["bytes"]) is int and 0<=x["bytes"]<=128*1024*1024 and re.fullmatch(r"[0-9a-f]{64}",x["sha256"]),"Invalid protocol file inventory")
        files[x["path"]]=x
    require(len(files)==len(p["inventory"]),"Duplicated protocol file")
    raw=p["source"].encode()
    import hashlib
    require(hashlib.sha256(raw).hexdigest()==files["protocol.json"]["sha256"] and len(raw)==files["protocol.json"]["bytes"],"Protocol source identity mismatch")
    expected={"base":base,**describe(base,p["source"],lambda name:files[name])}
    require(expected==p,"Protocol metadata differs from recorded source")
    return expected
