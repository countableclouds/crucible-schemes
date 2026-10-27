# Iterative implementation and construction comparisons

The resource baseline is designed for iteration. A candidate consists of an exact
construction, parameter tuple, implementation revision and build. Authors can add
new constructions or better implementations without changing the measurement
engine. A comparison fixes the machine, workload and measurement profile, then
compares explicitly selected observations. Stages are navigation, not scientific
identities or equal-security assertions.

Side-channel resistance is outside this evaluation baseline. It does not block
research implementations or initial measurements. No side-channel property is
inferred from average, median or maximum runtime.

## Preference rule

For a selected set of resource quantities, A dominates B when A has no larger cost
in every selected quantity and a smaller cost in at least one. If each has an
advantage, the result is a tradeoff. Equal measurements are a tie. Missing selected
measurements prevent a dominance conclusion. Runtime and memory require matching
comparison-profile identities; encoding sizes alone are machine-independent.

This is a comparison of recorded statistics. It does not infer statistical
significance, future worst-case bounds or a universal winner. Retain the sampling
distribution and repeat runs when small differences could be noise. Do not search
the archive for the fastest observation and silently select it.

To prefer A as a cryptographic proposal, both candidates must also satisfy the
chosen security and correctness requirements, either established separately or
explicitly assumed. These requirements are not estimated by this resource
pipeline. The CLI can attach an `--assumption` to make that condition explicit;
the result never labels that assumption verified. Cross-construction comparisons
remain possible without inventing security equivalence between route positions.

## Selected quantities

The default comparison includes public-key bytes, ciphertext bytes, public-setup
delivery bytes, median warmed KeyGen/Encaps/Decaps time, and the maximum observed
fresh-process RSS for each operation. Smaller is better for all nine quantities.
Warm operations use the shared context defined by the measurement profile;
per-key work remains inside the operation. Public context creation is measured
separately and can be included when comparing startup-sensitive uses.

Optional quantities are initialization time, first-call operation times, complete
serialized private-key storage, and linked executable storage. The dashboard
exposes checkboxes, and the CLI accepts an explicit `--metrics` list. Selecting a
subset defines a narrower preference; an improvement there need not improve an
omitted quantity. There is no weighted overall score or hidden exchange rate
between bytes, runtime and memory.

The stack and tracked heap-plus-stack views retain their separate instruments.
The pairwise comparison currently uses ordinary process RSS for memory; it does
not combine unrelated memory traces into a total-RAM number.

## Replacing implementations

Each construction has `implementations.json`, with a default and independently
versioned descriptors in `implementations/`. A descriptor pins the construction,
adapter, helper-source hashes and parameter mapping. Build records additionally
pin compiler invocations, linked libraries and generated parameter tables.
Changing the implementation does not change a configuration's mathematical ID.

```sh
python3 -m crucible_schemes implementations teaching-dh-kem --release 7
python3 -m crucible_schemes register-implementation my-kem --release draft-1 \
  --id portable-v1 --backend my-backend.json
python3 -m crucible_schemes benchmark my-kem --release draft-1 \
  --configuration MY_CONFIGURATION --implementation portable-v1 \
  --dependency .local/my-dependency/artifact.json --output .local/my-run
```

The first registered implementation becomes the default. `--make-default` can
select a newly registered revision as the default. Existing IDs cannot be
overwritten; use a new revision ID and retain the old sources, preferably under
distinct paths. A changed source file fails its pinned descriptor's check.
Descriptors may restrict `configurations` to a list of exact configuration IDs;
`null` means every admitted tuple, with unsupported executions still recorded as
explicit outcomes. An implementation must preserve the declared construction's
algorithms, randomness distributions, wire encodings and validation semantics.
A change to those semantics needs its own construction identity.

New measured packages contain their selected descriptor and source snapshot.
Audits read that snapshot, never today's implementation default. Older packages
use the frozen mappings in `compat/legacy-backends-v1.json` and their own archived
source bytes. Updating the registry therefore cannot reinterpret historical runs.

## Inspecting a comparison

In the dashboard, select a configuration, implementation and native measurement
profile, then pin it as A. Select the other candidate and pin it as B. The candidates
retain their exact records while navigating other constructions. Choose metrics
to inspect dominance, a tradeoff or missing evidence. Different implementations
never silently supply one another's missing measurements.

The equivalent read-only CLI operation is:

```sh
python3 -m crucible_schemes compare --resources reports/resources.json \
  --left-record PATH_FROM_RESOURCE_EXPORT --right-record OTHER_RECORD_PATH \
  --metrics public_key_bytes ciphertext_bytes encapsulate_ns decapsulate_ns \
  --assumption "Both candidates are assumed to meet the same stated security and correctness requirements"
```

The output identifies both configurations, implementations, builds, evidence
paths, profile hashes and the source projection hash. Record paths are explicit;
no automatic best-run selection occurs.

The DH v7 `montgomery-context-v1` implementation exercises this path with a real
alternative: it prepares a Montgomery context for the fixed public modulus once,
while retaining complete per-key operations. All 50 configurations passed fixed
byte-conformance checks against the separate reference. Three parameter points
have new standard-plan measurements for both implementations. This demonstrates
interchangeability; it is not a claim of a universal performance improvement.
