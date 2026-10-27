"""Create an explicitly unimplemented scheme package, without fake crypto."""
import hashlib
import json
from pathlib import Path
from . import catalogue as c


def create(identifier,name,root=c.ROOT):
    c.slug(identifier)
    if not isinstance(name,str) or not name.strip() or len(name)>160:raise ValueError("Invalid scheme name")
    base=root/"schemes"/identifier;base.mkdir(parents=True,exist_ok=False)
    folder=base/"constructions/draft-1";folder.mkdir(parents=True)
    def write(path,obj):path.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")
    spec="UNIMPLEMENTED RESEARCH DRAFT: "+name+"\n\nDefine exact Setup/KeyGen/Encaps/Decaps algorithms, distributions, byte encodings, input validation and rejection behavior. Replace the placeholder parameter domain. No correctness or security claim is supplied.\n"
    (folder/"specification.txt").write_text(spec)
    definition={"format":"crucible-construction-v1","scheme":identifier,"release":"draft-1","maturity":"unimplemented-draft",
        "specification_source":"specification.txt","specification_method":"file-sha256","specification_sha256":hashlib.sha256(spec.encode()).hexdigest(),
        "parameter_domain":{"kind":"constrained","fields":{"n":{"type":"integer","minimum":1,"maximum":1024}},"constraints":[],
                            "meaning":"Placeholder syntax only; replace with this construction's justified domain"},
        "configurations":[],"size_formulas":{k:None for k in ("public_key","private_key","ciphertext","shared_secret")},
        "setup":{"kind":"unspecified","delivery_bytes":None,"description":"Specify any setup and its delivery/caching conditions"},
        "private_key_representation":"unspecified",
        "domain_correctness":{"status":"not-assessed"}}
    write(folder/"definition.json",definition)
    write(folder/"stages.json",{"format":"crucible-route-v1","id":"default","description":"Select configurations after defining the parameter domain","stages":[]})
    write(folder/"backend.json",{"status":"pending-native-adapter","reason":"Implement and check the KEM before enabling native evaluation"})
    write(folder/"implementations.json",{"format":"crucible-implementation-registry-v1","default":None,"implementations":[]})
    write(base/"package.json",{"format":"crucible-scheme-family-v1","id":identifier,"name":name,"current_research":"draft-1",
        "constructions":[{"id":"draft-1","kind":"research","configuration_count":0}],"attacks":[],"research_runs":[]})
    catalogue=root/"catalogue.json"
    index=c.read(catalogue) if catalogue.exists() else {"format":"crucible-scheme-catalogue-v1","packages":[]}
    if any(x["id"]==identifier for x in index["packages"]):raise ValueError("Identifier already catalogued")
    index["packages"].append({"id":identifier,"package":f"schemes/{identifier}/package.json"});write(catalogue,index)
    return {"package":str(base),"status":"unimplemented-draft","next":"Define the construction and encodings, then implement evaluation/kemkit/ce_kem.h or the explicit-setup protocol interface"}
