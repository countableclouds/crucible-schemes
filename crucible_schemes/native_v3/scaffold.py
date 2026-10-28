"""An intentionally unimplemented starter. Unknown measurements remain unknown."""
import json
from pathlib import Path
from . import contract as c

ADAPTER='''#include "ce_kem.h"
/* Implement the serialized operations; do not add clocks or sample loops.
 * No prepared per-key state may survive a call in this measurement profile. */
int ce_open(const ce_config *config, void **state) {
    (void)config; *state = NULL; return CE_UNSUPPORTED;
}
void ce_close(void *state) { (void)state; }
int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    (void)state; (void)pk; (void)sk; return CE_UNSUPPORTED;
}
int ce_encapsulate(void *state, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    (void)state; (void)pk; (void)ct; (void)ss; return CE_UNSUPPORTED;
}
int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    (void)state; (void)sk; (void)ct; (void)ss; return CE_UNSUPPORTED;
}
int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
'''


def create(destination,name="New KEM",identifier="new-kem"):
    c.string(name,"scheme name");c.slug(identifier)
    root=Path(destination);root.mkdir(parents=True,exist_ok=False)
    manifest={"format":c.FORMAT,"scheme":{"id":identifier,"name":name,"revision":"draft-1","specification":"specification.txt"},
        "parameter_domain":{},"configurations":[{"id":"example","label":"Example parameters","parameters":{}}],
        "encodings":{f:{"kind":"unknown","reason":"Define this serialized encoding before measurement"} for f in c.FIELDS},
        "implementation":{"adapter":"adapter.c","sources":[],"label":"Unimplemented native adapter","private_key_representation":"Not yet specified","randomness":"Specify the random source and sampling rules",
            "setup":{"kind":"unspecified","artifacts":[],"description":"Specify none, fixed public setup, or generated setup"}},
        "claims":{k:"Not assessed" for k in ("security","correctness","assumptions","side_channels")},
        "evidence":{"known_answer_tests":[],"analysis":[]}}
    (root/"scheme.json").write_text(json.dumps(manifest,indent=2)+"\n")
    (root/"adapter.c").write_text(ADAPTER)
    (root/"specification.txt").write_text("UNIMPLEMENTED STARTER — not a cryptographic proposal.\n\nDescribe algorithms, domains, encodings, randomness, errors, setup, constants,\ndesign rationale, limitations and the provenance of any borrowed components.\nSupply exact parameter sets; their order does not imply a security ladder.\nState claims separately from supporting evidence. Include reproducible KATs\nwith controlled coins and independently checked expected outputs.\n")
    return c.load(root)
