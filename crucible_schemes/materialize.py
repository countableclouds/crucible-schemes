"""Create a one-configuration native package without changing the construction."""
import json
from pathlib import Path
import shutil
import sys
from . import catalogue as c


def native_parameters(definition, config, backend=None):
    if backend is None:
        from .implementations import select
        backend = select(definition, configuration=config["id"])["backend"]
    parameters = {}
    if backend["kind"] == "oqs": parameters["algorithm"] = config["parameters"].get("parameter_set",backend.get("algorithm"))
    elif backend["kind"] == "dhkem-x25519":
        parameters = {"curve":"X25519", "kem_id":32, "kdf":"HKDF-SHA256"}
    elif backend["kind"] == "ec-research":
        parameters = {k:v for k,v in config["parameters"].items() if type(v) in (int,str,bool)}
        parameters.update({"g_x":config["parameters"]["g"][0], "g_y":config["parameters"]["g"][1],
            "domain_parameters":c.canonical({k:config["parameters"][k] for k in ("p","a","b","q","g")}).decode(),
            "curve_code":int(config["parameters"]["transcript_profile"].rsplit("-",1)[1])})
    elif backend["kind"] in ("native", "frodo-research", "module-research", "rsa-research", "dh-research", "code-research"):
        encoding = backend.get("parameter_encoding", "scalar-v1")
        if encoding == "canonical-json-v1":
            parameters = {"construction_parameters":c.canonical(config["parameters"]).decode()}
        elif encoding == "scalar-v1":
            compiled = backend.get("compiled_parameters", [])
            if not isinstance(compiled,list) or any(type(k) is not str or k not in config["parameters"] for k in compiled) or len(set(compiled)) != len(compiled):
                raise ValueError("Invalid compiled parameter declaration")
            if any(type(v) not in (int,str,bool) and k not in compiled for k,v in config["parameters"].items()):
                raise ValueError("Structured native parameters require explicit canonical-json-v1 encoding")
            parameters = {k:v for k,v in config["parameters"].items() if k not in compiled}
        else:
            raise ValueError("Unknown native parameter encoding")
    else: raise ValueError("Unsupported materialization backend")
    return parameters


def prepare(definition, config, output, implementation=None, root=None):
    from .implementations import select
    root = root or c.ROOT
    snapshot = select(definition, implementation, configuration=config["id"], root=root)
    backend = snapshot["backend"]
    if backend["status"] != "native-adapter":
        raise ValueError(backend["reason"])
    sizes = config["sizes"]
    if any(type(sizes.get(x)) is not int for x in ("public_key", "private_key", "ciphertext", "shared_secret")):
        raise ValueError("Complete all serialized encodings before native measurement")
    if config["setup"].get("kind") not in ("none", "fixed-built-in") or config["setup"].get("delivery_bytes") != 0:
        raise ValueError("Separate or unspecified setup requires an explicit protocol-native-v1 package")
    if config.get("private_key_representation", "unspecified") == "unspecified":
        raise ValueError("Define the serialized private-key representation before native measurement")
    parameters = native_parameters(definition, config, backend)
    source = c.local_file(root, backend["adapter"])
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(source, output/"adapter.c")
    spec = {"construction":definition["release"], "configuration":config["id"],
            "specification_sha256":definition["specification_sha256"], "parameters":config["parameters"],
            "private_key_representation":config["private_key_representation"],
            "source": "Archived upstream specification in this repository; full construction identity is bound here",
            "correctness":config["correctness"],
            "implementation":{"id":snapshot["id"],"sha256":c.digest(snapshot),"manifest":"implementation.json"}}
    (output/"specification.txt").write_text(json.dumps(spec, indent=2, sort_keys=True)+"\n")
    (output/"implementation.json").write_text(json.dumps(snapshot, indent=2, sort_keys=True)+"\n")
    manifest = {"format":"crucible-kem-package-draft-1",
        "scheme":{"id":definition["scheme"], "name":definition["scheme"]+" / "+definition["release"],
                  "revision":definition["release"], "specification":"specification.txt"},
        "parameter_domain":{k:{"type":{int:"integer",str:"string",bool:"boolean"}[type(v)],"values":[v]} for k,v in parameters.items()},
        "configurations":[{"id":config["id"], "label":config.get("alias",config["id"]), "parameters":parameters}],
        "encodings":{k:{"kind":"fixed","bytes":v} for k,v in sizes.items()},
        "implementation":{"adapter":"adapter.c", "sources":[], "label":backend["label"],
            "private_key_representation":config["private_key_representation"], "randomness":"Native cryptographic RNG; complete generation inside each timed operation",
            "setup":{"kind":"none","artifacts":[],"description":config["setup"]["description"]}},
        "claims":{"security":"Not assessed by this resource pipeline", "correctness":json.dumps(config["correctness"],sort_keys=True),
            "assumptions":"See exact construction specification and its scoped claims", "side_channels":"Side-channel resistance is outside this evaluation baseline"},
        "evidence":{"known_answer_tests":[],"analysis":["implementation.json"]}}
    # Preserve required helper source files as part of the generated package inventory.
    for name in backend.get("sources",[]):
        src = c.local_file(root,name); target=output/src.name
        if target.exists(): raise ValueError("Duplicate helper basename")
        shutil.copyfile(src,target); manifest["implementation"]["sources"].append(src.name)
    (output/"scheme.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
    sys.path.insert(0,str(c.ROOT/"evaluation"))
    from kemkit import contract
    from protocolkit import starter,model
    package=contract.load(output)
    (output/"protocol.json").write_text(json.dumps(starter.kem_protocol(package),indent=2)+"\n")
    model.load(output)
    return {"configuration":config["id"],"package_id":package["package_id"],"output":str(output),"dependency":backend["dependency"],
            "implementation":{"id":snapshot["id"],"sha256":c.digest(snapshot)}}
