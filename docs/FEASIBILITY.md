# Reference-worker feasibility

`check-feasibility` tests a selected configuration against a **provisional**
challenge-hosting envelope. It neither admits a scheme nor assesses its security.
The ordinary `evaluate` workflow still supplies warm-operation graphs. These
are separate questions and produce separate evidence.

Run on a dedicated Linux cgroup-v2/systemd reference worker as a non-root user
with noninteractive permission to create transient system services:

```sh
python3 -m crucible_schemes check-feasibility ml-kem \
  --release fips203-oqs016-v1 --configuration ml-kem-fips203-oqs016-v1-ml-kem-512 \
  --dependency /var/lib/crucible-reference/oqs/artifact.json \
  --output /var/lib/crucible-reference/runs/mlkem-example
python3 -m crucible_schemes audit-feasibility \
  /var/lib/crucible-reference/runs/mlkem-example/feasibility.json
```

Use an actual configuration alias/hash from `parameters SCHEME --release RELEASE`;
alternatively use `--parameters tuple.json` for an admitted off-route tuple.
The example paths are placeholders for the pinned build artifacts. The command
does not install dependencies, download code, change the catalogue, contact the
website or run an attack. Run only reviewed native sources on this worker.
This tool is not a service for executing hostile uploads.

The initial pilot envelope is:

| Quantity | Limit |
|---|---:|
| Fresh public setup + public key | 1 MiB |
| Complete ciphertext | 64 KiB |
| Fresh KeyGen worker | 10 s |
| Fresh Encaps worker | 1 s |
| Fresh Decaps worker | 1 s |
| Cgroup charged memory, worker and descendants | 512 MiB |

Each exact target configuration must jointly meet the resource policy and have
a separately reviewed security assessment. Testing a cheaper stage cannot
establish feasibility at a stronger endpoint. An expensive but interesting
construction can remain on the scheme map. None of these numbers is a NIST
requirement, and passing them says nothing about cryptographic security.

Three fresh trials per operation are the default. They check the complete
serialized operation, including initialization, buffers, input parsing and
cleanup. Necessary public-input or secret-key fixtures are prepared separately
under a 12-second cap and retained only in private temporary IPC files, then
deleted. Every fixture outcome is recorded; a failed fixture is not silently
retried. Fixtures perform an honest exchange and agreement check. They are not
independent KATs or a proof of a negligible decryption-failure probability.

Workers have one assigned CPU, no external network, no swap, a process-count
limit and an output-file limit. The cgroup covers descendants, and the parent
removes them on completion, timeout or failure. The worker runs without root
or new privileges, with a read-only filesystem and explicit input paths.
Reference operation time excludes queueing and supervisor launch; it includes
fresh-process setup. It is not the same quantity as the warm native graph.

The kernel charges shared file-backed pages to a cgroup according to its own
accounting rules; already cached shared pages can be charged elsewhere. Thus
`MemoryPeak` is charged memory, not a literal sum of process RSS or proof of a
universal algorithm memory bound. Current-executable VmHWM is recorded separately.
Do not subtract unrelated baselines, silently add the two maxima, or put this
on the website as an intrinsic RAM curve. Aggregate hosting/concurrency still
needs a separate workload test. Linux documents possible transient limit excess:
<https://docs.kernel.org/admin-guide/cgroup-v2.html>.

Receipts retain the definition, exact tuple, implementation/package/build hashes,
supervisor source, effective limits, all planned attempts and validated numeric
worker events. Interrupted trials remain `started` or `incomplete`; fresh runs
require a new output directory. No keys or arbitrary worker logs are retained.
The read-only auditor checks schedule, encodings, agreement and artifact/limit
bindings. This is internal consistency, not machine attestation: a dishonest
producer can invent a consistent report. Official evaluation needs a trusted
reference worker or independent reproduction, never a participant checkbox.

Current support is fixed-encoding KEMs with no separately delivered setup.
Explicit setup and variable-length protocols require an appropriate measurement
boundary; their unsupported status is not a scientific rejection or a zero cost.

## Local exercise, 1 December 2026

The existing ARM64 Lima VM was used, with Debian 13, kernel
6.12.113+deb13-cloud-arm64, two guest CPUs/4 GiB memory and workers pinned to CPU0.
Frequency and host background load were not isolated. This is an identified
local reference candidate, not an attestation of the DigitalOcean production
host. It is a new comparison profile relative to the older kernel's graphs.

Five published reference configurations and the eight research endpoints were
rebuilt against hash-checked existing static libraries. 117 operation trials
and 78 fixture preparations passed. The slowest observed fresh worker was
0.441 seconds. Finite samples are not worst-case guarantees. RSA v4 was tested;
the separate v5 candidate still needs its matching native implementation.

Actual negative controls exercised timeout, nonzero exit, descendant OOM,
output overflow and network isolation. Separate insecure workflow fixtures
showed that cheap insecure code can pass resources, while wrong byte lengths,
disagreeing secrets and an oversized ciphertext do not. Five tampered-receipt
cases were rejected, even after recomputing the top-level digest.

Reproduce the controls in new directories:

```sh
python3 scripts/check_feasibility_controls.py --output /var/lib/crucible-reference/controls.json
python3 scripts/check_feasibility_workflow.py --output /var/lib/crucible-reference/fixture-checks
python3 scripts/check_admission_examples.py \
  --archived-root /path/to/prior/companion-build \
  --output /var/lib/crucible-reference/example-checks
```

Evidence: `evidence/admission-feasibility-20261201-v2.tar.gz`. It contains source,
numeric receipts, dependency provenance and a summary. Native objects/binaries
are omitted; their hashes and build recipes remain, with originals on the local
worker. Static libraries were reused, not independently rebuilt or re-certified.
This sample does not remeasure every intermediate configuration or malformed
input, nor execute the proposed scientific model screen.

The VM's automatic temporary-file cleaner removed old unused header-search
directories during a second pass. Those incomplete results were retained;
the final driver records omission only when the original compiler inventory
proves the missing directory supplied no used header. Used headers and every
linked library remain mandatory and hash-bound. Keep future builds and evidence
under durable `/var/lib/crucible-reference`, not `/tmp` or `/var/tmp`.
