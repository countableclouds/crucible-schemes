# Scheme package contract

The interface depends on KEM functionality, not on a hardness assumption. A byte
interface exposes KeyGen, Encaps and Decaps, complete encodings, randomness,
rejection behavior and any setup or preparation. Shared helpers measure these
operations under a named execution profile. A mathematical assumption alone is
not an executable KEM and cannot supply resource costs.

There are independent identities for construction, configuration, display route,
implementation build, measurement profile, evidence receipt, and correctness or
security assessment. Cost evidence is indexed by configuration + build + profile,
never only by a stage number. A claim can be revised without overwriting a run.

Implementations are selectable, independently versioned descriptors. Each measured
package archives the descriptor it used. Changing a construction's default
implementation cannot change historical evidence. Pairwise resource comparison
uses explicit records under matching measurement profiles, with security and
correctness eligibility established or assumed separately. Side-channel
resistance is outside the current baseline. See [COMPARISON.md](COMPARISON.md).

The parameter domain is either explicit tuples or typed fields with bounded
integer constraints. Enumerated domains are appropriate to named standardized
sets and fixed certified group tables. A broader parameter family can use a
constrained domain; its authors must justify mathematical admissibility separately.
Do not silently enlarge the domain of an existing frozen construction.

For every admitted tuple the inspector returns a resource record. Exact codec
sizes are calculated or declared. Native timing and memory require the selected
implementation and execution profile. Unsupported backends, resource limits,
timeouts and missing instruments return explicit outcomes, not invented numbers.
An unbounded mathematical domain cannot promise feasible experiments everywhere.

Stages select configurations for precomputation and display. Generate and store
receipts for those selections; retain the ability to evaluate other admitted
tuples on demand. Full integer parameters and byte counts remain integers, never
floating-point approximations. Website exports must handle values beyond 2^53.

Correctness is a mathematical claim with its scope, failure bound, assumptions
and evidence. Very small failure probabilities require analysis; routine tests
cannot certify them. Implementation conformance checks are still necessary before
presenting costs as those of the specified construction. A passing round trip is
smoke evidence, not an independent proof or a known-answer test.

The original NIST PQC call requests complete specifications, concrete parameters,
operation timings, input/output sizes, memory and platform details, and KATs:
https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Submission-Requirements/Algo-Specs-(PQC)
The call motivates this work; it does not endorse this schema or certify results.

Ordinary finite byte-oriented KEMs fit the operation model. Stateful, interactive,
distributed, streaming or accelerator-backed variants may require additional
profiles. Do not claim they are measured by a three-operation software profile
without accounting for their actual setup, communication and execution boundary.
