# Reproduce the resource pipeline

For the integrated implementation-to-graphs command and GitHub workflow, start
with [WORKFLOW.md](WORKFLOW.md). The commands below expose the individual stages
for dependency preparation, targeted inspection and reproduction of older runs.

Use a source checkout with Python 3.12+, Clang, a system C development toolchain,
`make`, `ar`, `size`, Perl and CMake. The commands below explicitly fetch pinned
public dependencies. Inspection and offline audits need only Python. The package
currently expects its catalogue, evaluation kit and data beside the Python module;
a standalone wheel is not the distribution format.

## Inspect and audit

```sh
python3 -m crucible_schemes validate
python3 -m unittest discover -s tests -q
python3 scripts/audit_research.py
python3 scripts/build_reports.py --output .local/rebuilt-resources
```

The report build audits every current native receipt and memory trace before
writing `resources.json`, `COVERAGE.md`, `dashboard.html` and `manifest.json`.
It does not execute scheme or attack code. `export_resources.py` is also available
when only the audited data and coverage table are needed.
Record hashes establish consistency and identity; an offline audit cannot prove
that a claimed experiment occurred. Independent reproduction is a separate status.

Most new raw receipts and Massif traces are losslessly compressed. Their original
hashes cover decompressed bytes. `audit-run` and `audit-memory` accept this storage
form; the unchanged older `evaluation/kit.py` auditor takes uncompressed JSON.
Executable/object files and local dependency builds are excluded from Git.

## Build a published reference and measure it

```sh
mkdir -p .local/downloads
curl --fail --location --retry 3 --output .local/downloads/liboqs.tar.gz \
  https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/5a1a854b0dc9f2141bdc771c555ee60c37950183
python3 scripts/build_liboqs.py --archive .local/downloads/liboqs.tar.gz \
  --output .local/oqs
python3 scripts/check_liboqs.py .local/oqs --output .local/oqs-kats.json
python3 -m crucible_schemes benchmark ml-kem --release fips203-oqs016-v1 \
  --configuration ml-kem-fips203-oqs016-v1-ml-kem-512 \
  --dependency .local/oqs/artifact.json --output .local/mlkem512
python3 -m crucible_schemes audit-run .local/mlkem512/record.json \
  --check-local-artifacts
```

The builder rejects an archive with the wrong SHA-256. It selects portable
reference builds and records compiler, flags and source inventory. The default
measurement plan is five workers, three warmup sequences, twenty measured sequences
per worker and five memory attempts per operation. Saved coverage pilots explicitly use the smaller
plan `--workers 2 --warmups 1 --trials 3 --memory-trials 2`.

All three complete serialized operations are timed inside C. Python process
startup and orchestration are outside these intervals. Per-key preparation is
not hidden in the warmed library state. Read the recorded profile before comparing
results: these timings are specific to the implementation, machine and workload.
An unsupported self-test hook is recorded as unsupported, not as a passed KAT.

## Parameterized research builds

For any listed Frodo research tuple, build its native library, compare it against
the preserved reference, then measure that same dependency:

```sh
python3 scripts/build_frodo_research.py --configuration frodo-lwe-v3-tier-1 \
  --dependency .local/oqs/artifact.json --output .local/frodo8-dependency
python3 scripts/check_frodo_native.py --dependency .local/frodo8-dependency/artifact.json \
  --output .local/frodo8-conformance
python3 -m crucible_schemes benchmark frodokem --configuration frodo-lwe-v3-tier-1 \
  --dependency .local/frodo8-dependency/artifact.json --output .local/frodo8
```

HQC and Classic McEliece use the equivalent configuration-bound builder:

```sh
python3 scripts/build_code_research.py hqc --configuration hqc-modeled-research-v3-tier-1 \
  --dependency .local/oqs/artifact.json --output .local/hqc-research-dependency
python3 -m crucible_schemes benchmark hqc --configuration hqc-modeled-research-v3-tier-1 \
  --dependency .local/hqc-research-dependency/artifact.json --output .local/hqc-research
```

Use `classic-mceliece` and `classic-mceliece-length-research-v1-tier-1` for the
corresponding code-family example. `parameters SCHEME` lists all accepted tuples.
The build refuses a configuration different from the one bound into its library.

DH and RFC9180 DHKEM use a pinned OpenSSL build:

```sh
curl --fail --location --retry 3 --output .local/downloads/openssl.tar.gz \
  https://github.com/openssl/openssl/releases/download/openssl-3.6.3/openssl-3.6.3.tar.gz
python3 scripts/build_openssl.py --archive .local/downloads/openssl.tar.gz \
  --output .local/openssl
python3 scripts/check_dh_native.py --dependency .local/openssl/artifact.json \
  --output .local/dh-conformance
python3 -m crucible_schemes benchmark teaching-dh-kem --configuration dh-v7-tier-1 \
  --dependency .local/openssl/artifact.json --output .local/dh-small
```

Use `implementations teaching-dh-kem --release 7` to inspect registered revisions.
Add `--implementation montgomery-context-v1` to both `check_dh_native.py` and
`benchmark` to reproduce the alternative implementation, using new output paths.
The selected descriptor and sources are archived inside each measured package;
changing the default implementation cannot reinterpret earlier receipts. See
[the comparison contract](COMPARISON.md) for registration and pairwise comparisons.

For RFC9180 use `benchmark dhkem-x25519 --release 1 --configuration
dhkem-x25519-v1-rfc9180` with the same dependency. RSA, custom EC and module
research ports also use this OpenSSL artifact. Check them before benchmarking:

```sh
python3 scripts/check_ec_native.py --dependency .local/openssl/artifact.json \
  --output .local/ec-conformance
python3 scripts/check_rsa_native.py --dependency .local/openssl/artifact.json \
  --output .local/rsa-conformance
python3 scripts/check_module_native.py --dependency .local/openssl/artifact.json \
  --oqs-dependency .local/oqs/artifact.json --output .local/module-conformance
```

Sntrup research uses its separately pinned NTRU Prime source and exact preserved
sampling substitutions:

```sh
curl --fail --location --retry 3 --output .local/downloads/ntruprime.tar.gz \
  https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz
python3 scripts/build_sntrup_research.py --archive .local/downloads/ntruprime.tar.gz \
  --dependency .local/openssl/artifact.json --output .local/sntrup-research
python3 scripts/check_sntrup_native.py --dependency .local/sntrup-research/artifact.json \
  --output .local/sntrup-conformance
```

The research core has process-global parameter state: use one configuration and
one thread per worker. It is not a general reentrant multi-session library.
Published reference timings are never substituted for research constructions.

## Linux memory

For the complete catalogue, the matrix script first collects the standard v2
native plan (100 measured exchanges per configuration), then measures the same
binaries with Massif in a separate phase:

```sh
taskset -c 0 python3 scripts/run_resource_matrix.py --phase native \
  --openssl .local/openssl/artifact.json --oqs .local/oqs/artifact.json \
  --sntrup .local/sntrup-research/artifact.json \
  --dependencies .local/matrix-dependencies --output .local/resource-matrix
taskset -c 0 python3 scripts/run_massif_matrix.py .local/resource-matrix
taskset -c 0 python3 scripts/run_stack_matrix.py .local/resource-matrix
```

Choose an allowed CPU on your host instead of assuming CPU 0 exists. Each
worker inherits that affinity. Use a new output directory for a new experiment.
`--resume` audits completed records and skips them, including failed attempts;
it does not replace them with successful retries. A crashed partial output needs
inspection and a separately identified rerun. `--scheme` selects one family for
a smaller matrix. The script builds configuration-specific dependencies as needed.
The v2 Massif profile limits allocation-tree detail while retaining up to 1,000
numeric snapshots and peak tracking. The original `--phase memory` path remains
available to reproduce v1, whose detailed traces can exceed the inspection limit.

Install Valgrind on Linux, then run a native build there before collecting memory:

```sh
python3 -m crucible_schemes memory .local/mlkem512/package \
  --build .local/mlkem512/build/build.json --output .local/mlkem512/memory
python3 -m crucible_schemes audit-memory .local/mlkem512/memory/memory.json
python3 -m crucible_schemes stack .local/mlkem512/package \
  --build .local/mlkem512/build/build.json --output .local/mlkem512/stack8m
python3 -m crucible_schemes audit-stack .local/mlkem512/stack8m/stack.json
```

The manually dispatched GitHub workflow performs this on five published
configurations. It uses Clang, verifies dependency hashes, runs library KATs, and
retains traces even if an attempt fails. Artifact retention is 30 days; durable
copies belong under `evidence/` or in hashed object storage before expiry.

Every output directory must be new. A rerun creates a new record; it does not
overwrite earlier evidence. The repository retains the early failed Frodo pilot
at `evidence/frodo640-native-pilot-v1.json` and two initial research pilots without
full CPU identification. Later successful/identified runs coexist with them.

The complete Linux reference matrix is archived in `evidence/runs/linux-reference-v2`.
Its `platform.json` retains supplementary physical-host, VM and guest-software
context, explicitly captured after collection. Comparison identities include this
declaration; it is not independent hardware attestation. Each original receipt
retains its own observed environment and exact build. The two infrastructure
interruptions and their remediation are documented in `evidence/operational-failures`;
neither replaced an unsuccessful timing observation with a successful one.
