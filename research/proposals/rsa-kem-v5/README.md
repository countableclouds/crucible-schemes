# RSA-KEM release 5 — candidate archive

This is a frozen copy of the existing website development candidate, not a new
research contribution or a submitted publication request. It uses RFC 9690
RSA-KEM/KDF3 with SHA-256. The precise construction, conditioning and open
correctness premise are in specification.json and notes/rsa-note.json.

Release 4 remains the companion catalogue's current research construction.
Its structured prime sampler, transcript KDF, private-key codec and measured
native adapter must never be relabelled release 5. No v4 timing or memory
observation has been copied to this candidate. No v5 publication binding exists.

The 50 candidate configurations and their original manifests are retained in
manifests.json. Early, small moduli are research configurations. The transport
container is not DER/CMS and Python exponentiation is variable-time. The
standard KEM procedure does not certify deployment safety or constant time.

To replay the retained public conformance inputs in an environment you have
prepared with the declared cryptography dependency:

    cd source
    python3 scripts/check_rsa_v5.py --replay ../evidence/conformance.json

This deliberately runs the retained source. Inspect it first. It checks all 50
profiles, 300 arithmetic/agreement cases, 350 malformed-input rejections and the
RFC known-answer example. It does not regenerate the test keys, prove future
key generation, establish entropy, or measure resources. All saved factors are
PUBLIC TEST KEYS and must never be used for a real challenge. The optional
exact-primality check described in the source has a separate FLINT dependency.

requirements.txt pins the direct library dependency, not an OS image or wheel
digest. The original runtime versions are in the retained receipt. A later
benchmark must record its own executable, dependencies and measurement profile.

Before native catalogue admission: review the conditional correctness claim;
choose a complete private-key serialization; port and independently check the
KDF and both generation paths; build a new exact implementation identity; and
collect fresh conformance and resource receipts. A new release gets new
configuration identities and explicit publication bindings. Prior v4 records
and frozen scientific references remain available unchanged.
