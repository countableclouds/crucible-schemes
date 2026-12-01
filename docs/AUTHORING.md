# Add a scheme

Start with `python3 -m crucible_schemes init my-kem --name "My KEM"`. The result
is explicitly unimplemented: unknown byte lengths, no stages, no correctness
bound and no security claim. The placeholder domain must be replaced.

1. Specify exact Setup, KeyGen, Encaps and Decaps algorithms, distributions,
   full byte encodings, validation and rejection. Include the full serialized
   private key, even when a seed or a prepared representation is also useful.
   Pin the specification hash in `definition.json`.
2. Define an enumerated tuple domain or constrained typed fields. The constraint
   language has bounded integer arithmetic, comparisons and no executable code.
   Domain membership is a declaration; give the mathematical reason the tuples
   are meaningful. Set `private_key_representation`, `setup`, byte formulas and
   scoped correctness claims. Use `null` for unknown sizes.
3. Select points for the website in `stages.json`. Configuration hashes bind the
   construction and exact parameters; the position in this route is not part of
   the hash. `costs --parameters tuple.json` also evaluates an admitted tuple
   absent from the route. Adding it to a route should not change its identity.
4. Implement the native byte interface in `evaluation/kemkit/ce_kem.h`. A fixed
   encoding implementation with no separate setup can use a `native` backend in
   `backend.json`. Identify the adapter path, any helper sources, dependency
   builder and implementation label. Structured constants may be compiled into a
   configuration-bound dependency; they must remain in its source inventory.
   Scalar parameters use `parameter_encoding: "scalar-v1"` (the default).
   For nested arrays or objects, select `"canonical-json-v1"`; the complete exact
   parameter tuple is passed as the `construction_parameters` UTF-8 string.
   The adapter must parse its declared schema without losing integer precision.
   Unhandled structured values are rejected rather than silently omitted.
   Alternatively, list fields in `compiled_parameters` when their values are
   embedded in a configuration-specific dependency. Its provenance must bind
   the complete exact tuple. Frodo's pinned CDF table uses this explicit path.
5. Check exact bytes with published KATs or a separate reference, including input
   validation and rejection. Round trips alone can miss the same error in both
   parties. Keep conformance records distinct from correctness-failure claims.
6. Run the selected measurement profiles and retain sources, hashes, all planned
   outcomes and raw numeric receipts. Export reviewed evidence for the website.

The [one-command workflow](WORKFLOW.md) handles step 6: `evaluate` compiles and
measures a registered implementation across its selected tuples, audits the
results and produces the resource graphs. Self-contained adapters need no external
dependency argument. Explicit setup and variable-length packages can use
`evaluate-protocol` with the preserved flow interface and its separate profile.

Before requesting numerical hosting, also run the separate
[reference-worker feasibility check](FEASIBILITY.md) at the exact assessed
configuration. It tests provisional time/memory/byte limits, records failures
and keeps resource evidence separate from scientific review. It does not
require an infinite parameter family or invent stages for a fixed scheme.

Register each implementation with `register-implementation SCHEME --release RELEASE
--id REVISION --backend BACKEND.json`. Select it using `prepare` or `benchmark`
with `--implementation REVISION`. Several implementations may coexist under the
same construction; their descriptors and source identities remain separate from
parameters and stages. New packages have an empty implementation registry until
code is supplied. See [COMPARISON.md](COMPARISON.md) for the full iteration and
comparison contract. Side-channel resistance is outside this evaluation baseline.

The default benchmark profile is now `serialized-native-honest-v3`: five workers,
three warmups, twenty measured exchanges per worker and five memory trials. See
[measurement profiles](MEASUREMENT-PROFILES.md) for boundaries and interpretation.
The original v1 runner remains available for reproduction of older records.

The automatic package generator presently handles fixed object lengths and
`setup.kind` equal to `none` or `fixed-built-in`, with zero setup delivery. It
rejects separate or unspecified setup. For explicit setup, variable lengths or
other operation graphs, use the preserved `protocol-native-v1` interface in
`evaluation/protocolkit/`; connecting those packages to the new catalogue exporter
is still work to do. Missing support is an explicit gap, not a zero-cost profile.

A built-in public parameter table is a declared deployment assumption. Its
distribution, loading and storage do not become free in every other deployment.
Likewise, a seed-storage profile must account for expansion when that work is
needed. Use a distinct profile for prepared keys, amortized setup, accelerator
transfers or other changed execution boundaries.

New parameters are not automatically new cryptographic schemes, and a new native
implementation is not automatically a new construction. Change the construction
identity when algorithms, encodings or distributions change. Keep independent
build identities for faithful implementations and immutable receipts for their
measurements. Never relabel a failed run after fixing the code.

The interface is assumption-independent for ordinary finite byte-oriented KEMs.
It is not a promise that every proposed protocol, every arbitrary parameter value
or every hardware target fits one execution profile. Stateful, interactive,
distributed and unusual setup models need explicit extensions.
