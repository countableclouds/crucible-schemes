# Crucible schemes

Private working repository for parameterized KEM implementations, reproducible
resource measurements, research notes and attack artifacts. This is an evaluation
workbench, not a production cryptographic library or NIST certification.

Each of the eight scheme families has a package in `schemes/`. Published reference
constructions and research variants have separate releases. A configuration is
identified by its exact parameters and construction; a stage is only a reference
to that configuration. Reordering stages does not change scientific identities.

The current catalogue contains 14 construction releases and 395 configurations.
Communication is declared for every configuration; 262 have native timing pilots,
including all 16 published reference configurations. Five published configurations
also have Linux heap-and-stack observations. These are small coverage pilots, not
controlled performance rankings. See the generated [coverage table](docs/COVERAGE.md).

The earlier Nonlinear Boundary Actions and Compact Transfer Actions proposals are
retained in [research/proposals](research/proposals/README.md). Two attack packages
are stored with exact games and configuration identities; the small-stage HQC
example has a local three-instance reproduction. No global best-attack claim is
made. Notes and future investigations live alongside their code and evidence.

Run commands from a source checkout with Python 3.12 or newer. The Python layer
orchestrates measurement; cryptographic timings come from compiled native code.

```sh
python3 -m crucible_schemes list
python3 -m crucible_schemes validate
python3 -m crucible_schemes parameters ml-kem --release fips203-oqs016-v1
python3 -m crucible_schemes costs ml-kem --release fips203-oqs016-v1 \
  --configuration ml-kem-fips203-oqs016-v1-ml-kem-512
python3 -m crucible_schemes stage-costs frodokem --output .local/frodo-costs.json
python3 -m unittest discover -s tests -q
python3 scripts/export_resources.py --output .local/resources
```

`costs --parameters parameters.json` accepts an exact parameter tuple independently
of any route. The imported releases admit their frozen tuples. New packages can
declare a constrained domain and bounded integer size formulas; this does not
certify mathematical admissibility or correctness beyond the declared rules.

Communication counts complete primitive objects. The default assumes fixed public
parameters built into both implementations; certificates, protocol negotiation and
software distribution are outside that boundary. Other setup profiles must charge
their actual delivery. Secret-key storage is not working RAM.

The preserved `evaluation/` kit supplies native C interfaces, serialized operation
boundaries, warmed/first-call profiles, raw numeric receipts, read-only auditors
and a graph renderer. Existing ML-KEM and RFC9180 DHKEM receipts are retained with
their original identities. The source snapshot in `upstream/` contains the current
research implementations and their local dependencies, with file hashes.

Native research coverage includes all current DH, Frodo, HQC and Classic McEliece
tuples. RSA, the compressed-curve research construction, reduced-degree ML-KEM and
the sntrup research family still need native ports. In particular, the family
directory named `dhkem-x25519` also contains a distinct custom-curve research
release; its published `1` release is the actual RFC9180 X25519 construction.

The frozen kit is tested with Clang on macOS and Linux. Its strict-warning GCC
build currently rejects compact formatting in the archived C sources; Linux CI
selects Clang explicitly and receipts identify the actual compiler. Fixing that
archive would require a new producer revision, not rewriting old evidence.

See [reproduction commands](docs/REPRODUCING.md), [adding a scheme](docs/AUTHORING.md),
[the contract](docs/CONTRACT.md), [memory methodology](docs/MEMORY.md),
[website integration](docs/WEBSITE.md), [research records](research/README.md)
and [remaining work](docs/ROADMAP.md). Measured, declared, claimed and missing
evidence remain distinct. The resource export is ready for integration; this
repository has not changed or deployed the Crucible website.

No project-wide redistribution license is granted by this initial private import.
Retain upstream notices and review licensing before any public release.
