# Crucible schemes

Private working repository for parameterized KEM implementations, reproducible
resource measurements, research notes and attack artifacts. This is an evaluation
workbench, not a production cryptographic library or NIST certification.

Each of the eight scheme families has a package in `schemes/`. Published reference
constructions and research variants have separate releases. A configuration is
identified by its exact parameters and construction; a stage is only a reference
to that configuration. Reordering stages does not change scientific identities.

```sh
python3 -m crucible_schemes list
python3 -m crucible_schemes validate
python3 -m crucible_schemes parameters ml-kem --release fips203-oqs016-v1
python3 -m crucible_schemes costs ml-kem --release fips203-oqs016-v1 \
  --configuration ml-kem-fips203-oqs016-v1-ml-kem-512
python3 -m crucible_schemes stage-costs frodokem --output .local/frodo-costs.json
python3 -m unittest discover -s tests -q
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

The frozen kit is tested with Clang on macOS and Linux. Its strict-warning GCC
build currently rejects compact formatting in the archived C sources; Linux CI
selects Clang explicitly and receipts identify the actual compiler. Fixing that
archive would require a new producer revision, not rewriting old evidence.

See [the implementation plan](docs/ROADMAP.md), [the contract](docs/CONTRACT.md),
[memory methodology](docs/MEMORY.md) and [research records](research/README.md).
Do not infer coverage from the presence of a package: measured, declared, claimed
and missing evidence remain distinct. The next work is to connect every native
backend, add faithful native ports, and complete memory instrumentation.

No project-wide redistribution license is granted by this initial private import.
Retain upstream notices and review licensing before any public release.
