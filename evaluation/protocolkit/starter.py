"""Generate a concrete executable standard KEM flow from an existing package."""
from . import model
from kemkit import contract as c

def kem_flow(identifier,label,count=1,cached=False):
    steps=[{"id":"keygen","kind":"call","operation":"keygen","party":"recipient","inputs":{},"outputs":{"pk":"recipient-pk","sk":"recipient-sk"}},
           {"id":"public-key","kind":"cached" if cached else "send","value":"recipient-pk","from":"recipient","to":"sender",**({"precondition":"The sender already has this exact recipient public key, obtained and authenticated earlier. That onboarding transfer is outside this incremental scenario."} if cached else {"channel":"public"})}]
    for i in range(count):
        suffix=str(i+1)
        steps.extend([
            {"id":"encapsulate-"+suffix,"kind":"call","operation":"encapsulate","party":"sender","inputs":{"pk":"recipient-pk"},"outputs":{"ct":"ct-"+suffix,"ss":"sender-ss-"+suffix}},
            {"id":"ciphertext-"+suffix,"kind":"send","value":"ct-"+suffix,"from":"sender","to":"recipient","channel":"public"},
            {"id":"decapsulate-"+suffix,"kind":"call","operation":"decapsulate","party":"recipient","inputs":{"sk":"recipient-sk","ct":"ct-"+suffix},"outputs":{"ss":"recipient-ss-"+suffix}},
            {"id":"agreement-"+suffix,"kind":"check-equal","left":"sender-ss-"+suffix,"right":"recipient-ss-"+suffix}])
    return {"id":identifier,"label":label,"description":("Incremental exchange with this recipient key already at the sender." if cached else "Recipient key delivered once to this sender; all ciphertexts then sent to that recipient.")+" Primitive payload only; certificates, authentication, transport and application data are outside this scenario.","exchanges":count,"steps":steps}

def kem_protocol(base):
    require_none=base["manifest"]["implementation"]["setup"]["kind"]=="none"
    model.require(require_none,"Automatic three-operation scaffold requires no separate setup; model setup explicitly with protocol-native-v1")
    return {"format":model.FORMAT,"backend":"ce-kem-v1","parties":["sender","recipient"],
            "interface_claim":"The native byte interface is the complete primitive encoding. No external per-key/per-encapsulation data or hidden prepared key state is required. Requires specification and implementation review.",
            "scope":"Complete serialized KEM primitive. Public keys require authentication by the embedding protocol; this accounting does not supply it. Key generation in a cached scenario constructs a fixture, not an online sender operation.",
            "types":{name:{"visibility":"public" if name in ("pk","ct") else "private","category":category,"codec":"Complete "+field.replace("_"," ")+" encoding defined by the pinned scheme specification and adapter.","length":{"encoding":field}} for name,field,category in zip(("pk","sk","ct","ss"),c.FIELDS,("public-key","private-key","ciphertext","shared-secret"))},
            "operations":{
                "keygen":{"stage":"keygen","inputs":{},"outputs":{"pk":"pk","sk":"sk"},"randomness":base["manifest"]["implementation"]["randomness"],"description":"Generate and serialize a fresh complete public/private key pair."},
                "encapsulate":{"stage":"encapsulate","inputs":{"pk":"pk"},"outputs":{"ct":"ct","ss":"ss"},"randomness":base["manifest"]["implementation"]["randomness"],"description":"Import and validate a serialized public key, encapsulate with fresh coins, return serialized ciphertext and shared secret."},
                "decapsulate":{"stage":"decapsulate","inputs":{"sk":"sk","ct":"ct"},"outputs":{"ss":"ss"},"randomness":"As specified by the implementation; deterministic decapsulation where the standard requires it.","description":"Import serialized private key/ciphertext, perform complete validation and decapsulation including specified rejection behavior, return shared secret."}},
            "flows":[kem_flow("fresh","Fresh exchange"),kem_flow("cached","Public key already cached",cached=True),kem_flow("reuse-5","Five exchanges, one delivered key",5)],"references":[]}
