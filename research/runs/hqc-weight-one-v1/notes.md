# HQC small-stage reproduction

The preserved weight-one public-transcript solver recovered the encapsulated
shared secret on three freshly generated instances of HQC research stage 1.
All three honest decapsulations agreed. This is a local reproduction on the exact
configuration in `run.json`, not a break of the published HQC parameter sets or a
claim to the best attack.

These are safe, defensive cryptographic tests using our own generated instances.
The solver received public parameters, public key and ciphertext. A separate
verifier held the target shared secret in memory and compared the returned
candidate. Neither private keys nor target secrets were stored in the public
artifacts. The solver was trusted local code; this demonstration does not provide
a sandbox against malicious submissions.

Recorded times cover the entire Python solver process, including startup and
reading the public JSON, and exclude generation. The original process could not
identify the CPU fully, so these values are not suitable for a ranked timing
comparison. Three successes do not establish a population success rate. This was
a bounded reproduction, not a new hour-long field investigation.

Reproduce fresh instances after building the first HQC research dependency:

```sh
python3 scripts/reproduce_hqc_attack.py \
  --dependency .local/hqc-research-dependency/artifact.json \
  --output .local/hqc-attack-new-run
```

The public JSON files permit running the same solver again. Independent checking
of its claimed success on new targets requires the generation/verifier procedure;
an offline hash audit alone cannot verify recovery of an undisclosed target.
