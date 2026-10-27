# A practical, reproducible resource baseline

The unit of comparison is a construction, exact parameter tuple, complete
implementation, build, deployment profile and workload. A mathematical scheme
alone has no machine-independent runtime or RAM requirement. Different optimized
implementations remain separate observations of the same construction.

The baseline covers one fresh key generation, one encapsulation to the serialized
public key, and one decapsulation from the serialized private key and ciphertext.
Sampling, validation, arithmetic, hashing, temporary allocation, serialization
and cleanup belong inside each operation. Only fixed public context and library
state may persist. A prepared per-key or batch profile must be separately named.
Adapters use the small C ABI in `ce_kem.h`; another compiled language may implement
that ABI. Python orchestrates processes and audits receipts, not timed arithmetic.

## Quantities and boundaries

| View | Primary quantities | Boundary |
|---|---|---|
| Communication | Complete public key, ciphertext, setup delivery; fresh/cached/reused-key totals | Primitive payload under the declared delivery policy. Shared secrets and private keys are not transmitted. |
| Runtime | KeyGen, Encaps, Decaps elapsed nanoseconds; median, quartiles, mean, range and sample count | Complete serialized operation, with initial context creation and first-call results separately retained. |
| Memory | Per-operation fresh-process peak resident bytes, with baseline alongside | Includes the executable's resident libraries, initialization, caller buffers and operation. This is an observed deployment footprint. |
| Memory detail | Stack watermark; coherent tracked heap + stack peak where available | Instrument-specific scope. Never add maxima from different executions or subtract unrelated RSS baselines. |
| Storage | Complete serialized private key and linked executable file bytes | Neither is working RAM; executable includes the harness and linked dependencies. |

The primary memory view is usable for every current native configuration. It
answers how large this single-operation process became on this platform. It
does not predict a microcontroller's RAM requirement or the incremental cost of
an extra session in a persistent server. Those require their own target and
lifetime profiles. Heap + stack traces help explain algorithm allocations, but
their scope is narrower than process residency and their failures remain visible.

## Versioned measurement plans

The original `serialized-native-honest-v1` runner remains byte-for-byte preserved
in `evaluation/kemkit`. The v2 fork is in `crucible_schemes/native_v2` and records
its ancestry. Its measured operation code and C ABI are unchanged. It increases
the worker timeout from 30 to 300 seconds, identifies Linux CPU affinity and ARM
CPU identifiers, and uses this explicit default plan:

- Five independent worker processes, each with a first exchange and three warmups.
- Twenty measured fresh-key exchanges per worker: 100 observations per operation.
- Five separate fresh-input memory trials per operation for RSS, baseline and stack.
- Two additional trials per operation for the separate Linux Massif profile.

The complete matrix also uses five trials per operation with the separately
versioned 8 MiB stack probe. This accommodates the largest current McEliece stack
requirements while preserving failures from the original 1 MiB instrument.
Massif v2 bounds attribution-tree detail and trace-file size; its coherent numeric
snapshot quantity remains explicit. See [MEMORY.md](MEMORY.md) for instrument
limits and why these quantities must not be collapsed into one total-RAM number.

This is a reproducible sampling policy, not a precision guarantee. Quantiles are
descriptive sample statistics, not confidence intervals or tail guarantees.
Preserve per-worker medians and the full sample stream so noise is inspectable.
No complete-series performance number is issued when a scheduled call fails or
the stream is incomplete. There are no successful-only retries or discarded slow
observations. A later run gets a new directory and identity.

The complete matrix script runs native timing first, then instruments the same
binaries for memory. Instrumented elapsed times never enter the performance view.
All randomness and private fixtures remain inside native processes and anonymous
pipes; durable records contain numeric outcomes and source/build identities.

## Platform interpretation

The local Linux matrix uses a dedicated two-vCPU, 4-GiB ARM virtual machine with
the measurement process pinned to guest CPU 0. The host's physical CPU scheduling
and frequency remain OS-managed. These are platform-specific reference results,
not a controlled bare-metal ranking. The VM configuration, OS, compiler, library
builds, actual CPU identifiers, affinity and instrument version accompany the run.
Portable reference ports and optimized dependencies are identified separately;
equal optimization effort is not implied by a common compiler flag.
The archived `platform.json` supplies additional physical-host and guest-software
context, captured after collection. Its hash is included in comparison identities;
it is a recorded declaration, not independently attested machine identity.

A comparison must match workload, profile, environment, sampling and encoding
semantics, then inspect implementation choices. An absent observation is missing,
never zero. A nonzero failure count is visible, never silently averaged away.
Timing does not establish side-channel resistance, security level, or negligible
correctness failure. Correctness arguments remain scoped claims with evidence.

## Relation to NIST and extension points

NIST's [PQC cost criteria](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Cost-%28Evaluation-Criteria%29)
separate object sizes, public/private operations, key generation, cached/fresh-key
applications and failures. Its [submission requirements](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Submission-Requirements/Algo-Specs-%28PQC%29)
motivate explicit algorithms, parameters, implementations and reproducible tests.
This schema addresses resource evidence for those questions. NIST has not approved
it, and one platform cannot cover all software, hardware and application tradeoffs.

All current catalogue configurations have fixed encodings and built-in public
parameters. The higher-level wrapper deliberately refuses a separately delivered
setup or unspecified encoding. The preserved `protocolkit` has explicit setup,
message-flow and variable-length interfaces for future constructions; such a
construction needs that profile and corresponding observations. Do not force it
into `pk+ct`, treat capacity as actual length, or hide setup behind initialization.
