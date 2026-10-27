# DH implementation comparison

These six runs exercise implementation interchangeability at DH v7 route positions
1, 25 and 50. Each configuration was measured with `reference-v1` and
`montgomery-context-v1` using the same pinned OpenSSL dependency and native v2
sampling plan: five workers, three warmups, twenty measured sequences per worker
and five separate memory trials per operation. Each receipt preserves its build,
environment and observations. The host was the local Apple M5 Mac, without CPU
isolation or frequency control; this is not independent replication.

The alternative prepares a context for the fixed public modulus once during
worker initialization. It preserves the construction, sampling, encodings,
validation and complete per-key operation boundaries. Initialization and first
calls remain separately available. The retained public context contributes to
process memory. All 50 configurations passed the separate reference's fixed-byte
checks, recorded in `evidence/dh-montgomery-conformance-v1.json`.

At these three configurations the alternative has lower recorded warm-operation
medians, while some observed process-memory peaks are higher. The default nine
comparison quantities therefore produce a tradeoff at each point. These are
comparisons of observations, without a significance or universal-speedup claim.
The other 47 configurations have no measured resource record for this alternative;
neither Massif nor companion stack measurements were collected for it here.

Select the Darwin profile and these exact record paths when comparing. The older
Linux reference matrix has a different profile. Comparisons keep the records
explicit instead of selecting the fastest archived run. Side-channel resistance
is outside this evaluation baseline.
