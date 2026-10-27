"""Compile a pinned native operation worker; run bytes only through private IPC."""
from __future__ import annotations
import json
from pathlib import Path
import platform
import shlex
import struct
from kemkit import contract as c, native as old
from .model import require

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent

def sources():
    names=["protocolkit/"+s for s in ("model.py","native.py","trace.py","protocol.h","worker.c","bridge.c","profile.json")]
    names += ["kemkit/contract.py","kemkit/native.py","kemkit/ce_kem.h"]
    return [{"path":n,"sha256":c.file_hash(ROOT/n)} for n in names]

def table(p):
    m=p["manifest"];q=old.cstring;lines=[]
    for i,cfg in enumerate(p["configurations"]):
        params=[]
        for name,value in sorted(cfg["parameters"].items()):
            kind=p["base"]["manifest"]["parameter_domain"][name]["type"]
            params.append("{"+",".join(q(x) for x in (name,kind,value if type(value) is str else str(value).lower()))+"}")
        lines.append(f"static const pk_parameter parameters_{i}[]={{"+(",".join(params) or "{0}")+"};")
        types=["{"+q(name)+","+str(rule["capacity"])+"}" for name,rule in sorted(cfg["lengths"].items())]
        lines.append(f"static const pk_type types_{i}[]={{"+",".join(types)+"};")
    lines.append("static const pk_config pk_configs[]={")
    for i,cfg in enumerate(p["configurations"]):
        lines.append("{"+q(cfg["id"])+f",parameters_{i},{len(cfg['parameters'])},types_{i},{len(cfg['lengths'])}"+"},")
    lines.extend(["};",f"static const size_t pk_config_count={len(p['configurations'])};"])
    for i,(name,op) in enumerate(sorted(m["operations"].items())):
        for side in ("inputs","outputs"):
            args=["{"+q(arg)+","+q(typ)+"}" for arg,typ in sorted(op[side].items())]
            lines.append(f"static const pk_argument {side}_{i}[]={{"+(",".join(args) or "{0}")+"};")
    lines.append("static const pk_operation pk_operations[]={")
    for i,(name,op) in enumerate(sorted(m["operations"].items())):
        lines.append("{"+q(name)+f",inputs_{i},outputs_{i},{len(op['inputs'])},{len(op['outputs'])}"+"},")
    lines.extend(["};",f"static const size_t pk_operation_count={len(m['operations'])};"])
    return "\n".join(lines)+"\n"

def build(p,output,includes=(),libraries=(),dependency_evidence=()):
    require(platform.system() in ("Darwin","Linux"),"Native profile requires macOS or Linux")
    require(all(type(r["capacity"]) is int and 0<=r["capacity"]<=c.MAX_BUFFER for cfg in p["configurations"] for r in cfg["lengths"].values()),"Specify finite runner capacities before native execution; unknown lengths remain statically reportable")
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    includes=[Path(x).resolve(strict=True) for x in includes];libraries=[Path(x).resolve(strict=True) for x in libraries]
    require(all(x.is_dir() for x in includes) and all(x.is_file() and x.suffix==".a" for x in libraries),"Use include directories and explicit static libraries")
    (out/"protocol_table.h").write_text(table(p));(out/"config_table.h").write_text(old.config_header(p["base"]))
    imp=p["base"]["manifest"]["implementation"];root=p["root"]
    units=[HERE/"worker.c",c.local_file(root,imp["adapter"]),*[c.local_file(root,x) for x in imp["sources"] if x.endswith(".c")]]
    if p["manifest"]["backend"]=="ce-kem-v1": units.append(HERE/"bridge.c")
    require(len(units)==len(set(units)),"Duplicate compilation unit")
    commands=[];deps={};objects=[]
    for i,source in enumerate(units):
        obj=out/f"unit-{i}.o";dep=out/f"unit-{i}.d"
        cmd=["cc","-std=c11","-O3","-Wall","-Wextra","-Werror","-pthread","-MMD","-MF",dep,"-MT","object",*[v for path in (HERE,ROOT/"kemkit",out,root,*includes) for v in ("-I",path)],"-c",source,"-o",obj]
        old.run_command(cmd,out);commands.append(list(map(str,cmd)));objects.append(obj)
        names=shlex.split(dep.read_text().replace("\\\n"," "));require(names[0]=="object:","Unexpected compiler dependency file")
        for name in names[1:]: deps[str(Path(name).resolve())]=c.file_hash(name)
    binary=out/"protocol-worker";cmd=["cc","-pthread",*objects,*libraries,"-o",binary]
    old.run_command(cmd,out);commands.append(list(map(str,cmd)))
    linked=[{"path":str(x),"sha256":c.file_hash(x)} for x in libraries];support=[]
    for path in dependency_evidence:
        record=c.strict_json(path)
        require(record.get("library_sha256") in {x["sha256"] for x in linked},"Dependency provenance does not match linked library")
        support.append({"file_sha256":c.file_hash(path),"record":record,"verification":"Supplied provenance matches library digest; not independent attestation"})
    result={"format":"crucible-protocol-build-v1","protocol_id":p["protocol_id"],"sources":sources(),"commands":commands,"compiler_dependencies":deps,"libraries":linked,"dependency_evidence":support,
            "compiler":old.run_command(["cc","--version"],out).decode().strip(),"sdk":old.run_command(["xcrun","--show-sdk-version"],out).decode().strip() if platform.system()=="Darwin" else None,
            "os":platform.system(),"architecture":platform.machine(),"table_sha256":c.file_hash(out/"protocol_table.h"),"binary":str(binary),"binary_sha256":c.file_hash(binary)}
    result["sha256"]=c.digest(result);(out/"build.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");return result

NUMBERS={"status","opened","duration_ns","init_ns","close_ns","clock_resolution_ns","clock_pair_ns","rss_before_bytes","rss_peak_bytes","io_capacity_bytes","guard_bytes"}
def metadata(m,op,cfg):
    c.exact_keys(m,NUMBERS|{"guards_valid","lengths"})
    require(all(type(m[k]) is int and 0<=m[k]<2**63 for k in NUMBERS),"Invalid numeric metadata")
    require(m["status"] in range(5) and m["opened"] in range(5) and type(m["guards_valid"]) is bool,"Invalid call status")
    require(isinstance(m["lengths"],list) and len(m["lengths"])==len(op["outputs"]) and all(type(n) is int and 0<=n<2**63 for n in m["lengths"]),"Invalid output length metadata")
    require(m["rss_peak_bytes"]>=m["rss_before_bytes"] and m["clock_resolution_ns"]>0 and m["clock_pair_ns"]>0,"Invalid instrument readings")
    caps=sum(cfg["lengths"][t]["capacity"] for side in ("inputs","outputs") for t in op[side].values())
    require(m["io_capacity_bytes"]==caps and m["guard_bytes"]==32*(len(op["inputs"])+len(op["outputs"])),"Driver memory scope mismatch")
    if m["status"]==0: require(m["opened"]==0 and m["guards_valid"],"Successful call with failed initialization/guards")
    if m["opened"]!=0: require(m["status"]!=0 and m["duration_ns"]==0,"A failed initializer cannot execute the operation")
    return m

def invoke(p,build,cfg,operation,values):
    op=p["manifest"]["operations"][operation]
    payload=b"".join(struct.pack(">Q",len(values[k]))+values[k] for k in sorted(op["inputs"]))
    outcome,raw=old.worker(build["binary"],p["root"],[cfg["id"],operation],payload)
    meta=None;outputs={}
    try:
        require(outcome["status"]=="complete" and raw[:8]==b"CPKIPC01" and len(raw)>=16,"Worker failed or returned invalid private frame")
        size=struct.unpack(">Q",raw[8:16])[0];require(size<=4096 and len(raw)>=16+size,"Invalid metadata framing")
        meta=metadata(c.json_data(raw[16:16+size]),op,cfg);pos=16+size
        if meta["status"]==0:
            for (name,typ),length in zip(sorted(op["outputs"].items()),meta["lengths"]):
                require(c.check_length(cfg["lengths"][typ],length) and pos+length<=len(raw),"Output does not match declared encoding/capacity")
                outputs[name]=raw[pos:pos+length];pos+=length
        require(pos==len(raw),"Unexpected private frame data")
    except (ValueError,TypeError,KeyError,UnicodeError,struct.error):
        # Never retain malformed text: it could contain keys or other secret logs.
        outputs={};meta=None;outcome["status"]="error" if outcome["status"]=="complete" else outcome["status"]
    ok=outcome["status"]=="complete" and meta is not None and meta["status"]==0
    return {"outcome":outcome,"metadata":meta,"status":"complete" if ok else "failed"},outputs if ok else {}
