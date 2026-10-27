# Resource data for Crucible

`scripts/export_resources.py` produces an audited `resources.json` projection and
a human-readable coverage table. It leaves the original evidence intact. The
website integration consumes reviewed publications through the workflow in
[PUBLICATION.md](PUBLICATION.md). Its one-time migration and activation are
separate from generating a local dashboard.

The self-contained [resource dashboard](../reports/dashboard.html) implements
the four entries with construction/configuration selectors, complete communication
accounting, separate warm/first-call runtime, process memory, stack, heap + stack,
executable storage, exact values and evidence links. It makes no network requests
until the reader opens a source link. Generate it with:

```sh
python3 scripts/render_resource_dashboard.py --resources reports/resources.json \
  --output NEW_DASHBOARD.html
```

Every graph uses a single selected comparison profile. Records with the same
profile remain selectable in archived path order; the viewer never selects the
fastest run. Failed or missing measurements are gaps. Timing whiskers are sample
quartiles. Communication reuse uses exact integer arithmetic; quantities outside
JavaScript's exactly representable coordinate range remain in the exact table
and are not plotted. Display routes come from the scheme's stage file and retain
their own identity separately from parameters and measurements.

An implementation selector filters all native and instrumented views. The pairwise
comparison panel pins exact candidate records across constructions, compares
selected metrics and reports observed dominance, tradeoffs, ties, incomplete
evidence or incompatible measurement profiles. It does not silently choose an
implementation's best run or borrow another implementation's missing result.
Security and correctness eligibility are external conditions; side-channel
resistance is outside this baseline. [COMPARISON.md](COMPARISON.md) defines the rule.

The current generated snapshot is [reports/resources.json](../reports/resources.json).
Its manifest records its hash and generator identity. CI regenerates it and
compares exact bytes, so stale projections fail validation. Rebuild all four
artifacts together with `python3 scripts/build_reports.py --output NEW_DIRECTORY`.

The four main entries can remain navigable while exposing several views:

| Entry | Default view | Detail views |
|---|---|---|
| Communication | Complete public key and ciphertext bytes | Fresh exchange, cached key, reuse count, setup assumptions; serialized private-key storage separately |
| Computation | KeyGen, Encaps and Decaps native elapsed time | Sampling distribution and failures, implementation/platform details, stack, process RSS, scoped heap + stack, whole-executable footprint |
| Correctness | Exact claim, assumptions and evidence status | Proven/claimed failure bound, conformance checks, observed honest failures and test denominator |
| Security | Existing reviewed assessments and assumptions | Scoped attacks, model versions and uncertainty; this resource pipeline supplies no security-bit estimate |

Do not collapse memory components into an exact RAM number, or routine successful
exchanges into a negligible failure bound. A scheme with missing evidence should
remain visible with an explicit gap. Unknown values must never plot at zero.

Each point carries scheme, construction release, exact parameter tuple and stable
configuration ID. A display route chooses points; its ordering cannot alter the
measurements. Integers above JavaScript's exact range are exported as
`{"type":"integer","decimal":"..."}`. Keep these exact when filtering or computing
costs, and only convert a display coordinate with an explicit precision policy.

Native entries include raw-record references, implementation receipt identities,
sampling plan, machine/compiler details and a comparison-profile hash. Use the
hash to group the same recorded method/environment, then inspect build choices:
it is not proof of equal optimization effort, equal security or a controlled
machine. Reject missing CPU identification for ranked timing comparisons. Do not
choose the smallest observation across implementations or dates without an
explicit selection policy. Show multiple comparable implementations when useful.

Memory entries retain their own instrument, build and scope. Massif's observed
peak is a simultaneous sum within a snapshot. Instrumented timings do not enter
the native speed graph. Native RSS and stack-watermark receipts remain available
as separate quantities. Executable size is the entire linked measurement binary,
including harness and dependencies; it is not the scheme's incremental code size.

For communication, the baseline is primitive payload under built-in fixed public
parameters: fresh `pk + ct`, cached `ct`, and one delivered key plus `r` ciphertexts
for reuse. Certificates, framing, authentication, negotiation and application data
belong to an embedding-protocol profile. Full declared setup delivery is included
when present in a resource declaration; execution of such profiles requires the
explicit protocol path. Actual returned lengths cross-check fixed declarations in
native measurements. Variable-size constructions will need distributions/bounds and
their corresponding protocol evidence, rather than one fabricated exact length.

Only the resource records' numeric summaries are recomputed by the offline audit.
Reported provenance and other run assertions remain attributable statements.
Binary file size can additionally be checked when local build artifacts exist;
it cannot be remeasured from an absent executable. Independent reproduction and
scientific review must remain separate from consistency checking and publication.

The NIST PQC [algorithm submission requirements](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Submission-Requirements/Algo-Specs-%28PQC%29)
motivate exact algorithms/parameters, KATs, operation performance, sizes, memory
and platform descriptions. Its [cost criteria](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Cost-%28Evaluation-Criteria%29)
also motivate fresh/cached usage and workload-dependent costs. These are reasons
for the fields we chose, not NIST endorsement of this schema. Protocol integration,
side channels, failure analysis and cryptanalytic confidence still require review.
