# From a standard implementation to resource graphs

The registered KEM workflow validates the selected construction and implementation,
compiles each selected parameter tuple, collects the standard measurements, audits
the numeric receipts and renders a portable dashboard. There is no scheme-specific
graph code. The author supplies the algorithms and their byte interface, exact
parameter/encoding declarations and any required dependency build artifact.

For repeated runs on the same operator-controlled Linux machine, use the
[durable reference workflow](REFERENCE-WORKER.md). It retains a versioned machine
profile and dependencies, serializes collection, and reuses matching audited
observations per configuration. The fresh `evaluate` command below remains
available; it always starts a new experiment.

## One command

After following [AUTHORING.md](AUTHORING.md), a self-contained adapter needs:

```sh
python3 -m crucible_schemes evaluate my-kem --release draft-1 \
  --implementation portable-v1 --output .local/my-evaluation
```

An implementation with a library supplies its pinned local build record:

```sh
python3 -m crucible_schemes evaluate teaching-dh-kem --release 7 \
  --implementation montgomery-context-v1 \
  --configuration dh-v7-tier-1 --configuration dh-v7-tier-25 \
  --configuration dh-v7-tier-50 \
  --dependency .local/openssl/artifact.json --output .local/dh-graphs
```

Open `.local/dh-graphs/dashboard.html`. The output contains:

- The four-view dashboard, with communication and computation graphs. Memory is
  inside Computation, with distinct process, stack and tracked heap quantities.
- `resources.json`, the same audited projection format used by the catalogue.
- `plan.json`, pinning configurations, implementation, dependencies and sampling.
- `workflow.json`, recording each collection outcome and unavailable instrument.
- The construction/specification snapshot, native packages and compressed receipts.
- `manifest.json`, hashing the portable artifacts. Compiled binaries are excluded
  from this inventory; local builds remain available alongside it.

Source and evidence links resolve inside this directory. Copy the complete portable
inventory with the dashboard to retain those links. The HTML embeds its graph data,
so opening it does not require a web server or running scheme code.

Without selection flags the command follows the declared stage route. Repeat
`--configuration` to select exact aliases/hashes, or repeat `--parameters file.json`
to measure admitted tuples that are not on the route. That exact selection and
order appear in the output; unselected configurations are not accidentally plotted.

For configuration-specific builds, use `--dependency-map map.json`. The JSON object
maps **exact selected configuration hashes** to artifact paths relative to the map
file, or `null` for self-contained code. The map must cover the selection exactly.
Dependency builders remain explicit; the generic command does not download or
execute build recipes from unreviewed package metadata.

## Measurement boundary

The standard native v3 plan measures five workers, three warmups, twenty timed
sequences per worker (100 observations per operation), and five fresh-process
memory trials per operation. Complete native KeyGen, Encaps and Decaps operations
are timed; Python orchestration is outside those intervals. Initialization and
first-call observations remain separate. See [MEASUREMENT-PROFILES.md](MEASUREMENT-PROFILES.md).

Comparison profiles retain CPU identity, architecture, operating system, compiler,
affinity, frequency-control policy and sampling. An instantaneous Linux `cpu MHz`
reading is retained separately as an observation, so normal clock variation under
the same policy does not split every configuration into a different graph. This
does not turn an OS-managed host into a fixed-frequency measurement environment.

Memory selection is explicit:

| Option | Collection |
|---|---|
| `--memory auto` (default) | Process RSS, companion stack probe on supported hosts, and Massif when Linux with Valgrind is available. Unavailable instruments are recorded. |
| `--memory full` | Requires Linux and Valgrind before creating output; collects all three instrument families. |
| `--memory rss` | Process RSS from the native plan; separate stack and Massif collection marked unrequested/unavailable. |

The companion probe uses five trials per operation; Massif v2 uses two. None of
these quantities alone proves an exact device RAM-fit bound, and different
component maxima are never added together. Unsupported platforms or instrumentation
cannot produce a zero-cost point.

The command requires a new output directory. It does not retry failed experiments,
overwrite earlier evidence or select the fastest run. A compiler failure is saved
with the corresponding missing measurement. A partial measured schedule remains
incomplete, and the command exits with status 2 after producing the report. A
structurally invalid or inconsistent receipt blocks projection instead of being
treated as trustworthy evidence. A killed process leaves its partial directory;
use a new directory for a new experiment.

Elapsed pipeline phases are retained separately as
`crucible-orchestration-timings-v1` records, using `time.monotonic_ns`. Per-configuration
outcomes distinguish the native build and collection from auditing, companion stack
collection and Massif collection. Native subphases are nested within `native_total`;
do not add that total to its own subphases. Each executed Massif process also retains
its wall-clock duration, distinct from the allocation-byte clock in its trace.
These measurements describe preparation/profiling overhead, not cryptographic
operation speed. The existing 100 native observations per operation are unchanged.
An exception records a failed phase; a completed phase does not itself certify a
successful cryptographic or numerical result. Older evidence need not contain
these optional timing records and is not backfilled with invented durations.

Security, negligible correctness failure probabilities and side-channel resistance
are outside this automatic resource evaluation. Honest exchanges and adapter checks
are test evidence. Constant-time or deployment-readiness claims are not inferred.

## Rebuild without running the implementation

```sh
python3 -m crucible_schemes report-evaluation .local/dh-graphs \
  --output .local/dh-graphs-rebuilt
```

This checks the artifact inventory and numeric evidence, then copies the portable
evidence and regenerates graphs in a new directory. It executes no scheme code and
does not need the original compiled binaries. Use the corresponding source checkout
for the pinned construction and measurement producers. File hashes establish
consistency, not independent proof that an experiment occurred.

## GitHub workflow

Every normal validation run regenerates the archived catalogue dashboard and
offers a `resource-dashboard` download. No new scheme measurements occur in this
read-only reporting step.

The manually dispatched **Implementation to resource graphs** workflow accepts a
scheme, release, implementation revision and comma-separated configurations. It
builds the repository's pinned dependencies, measures on Linux with the full
memory instruments, and uploads `resource-evaluation-SCHEME-RELEASE-ATTEMPT`, including failed outcomes.
Open `dashboard.html` after extracting the artifact. A blank configuration input
selects the full stage route, which can be substantially more expensive.

The dispatch helper understands the dependency recipes of the current families
and self-contained native adapters. A new external dependency needs its own reviewed
build step and then the generic `evaluate` command. Recipes follow the selected
release's implementation backend: standard sntrup uses liboqs, while its research
native implementation uses the pinned NTRU Prime/OpenSSL recipe. A scheme name
alone does not select that research dependency. After the liboqs checks pass,
the helper retains the original `library-kats.json` under the evaluation's `support/`
directory. The plan and portable manifest bind its exact bytes and hash; read-only
report rebuilding and final publication packaging preserve that receipt. It is
upstream library KAT evidence, not an adapter audit or mathematical correctness
proof. Evaluations that did not run that check do not manufacture a receipt.
The dispatch helper also retains dependency-download, build, restore and KAT phase
durations in `support/preparation-timings.json`. Both manual workflows now build
each required common library once per exact run/attempt, then restore verified
artifacts at their unchanged absolute paths. Each liboqs consumer still runs all
15 fresh KATs. Configuration-specific derived libraries are still built locally.
Only libraries used by at least two selected jobs are shared; singleton consumers
keep fresh inline preparation, and single-binding runs skip the preparation job.
See [the shared dependency contract](SHARED-DEPENDENCIES.md) for source, ABI,
inventory and failure checks. Local CLI use without `--shared-dependencies`
continues to build fresh dependencies.

Preparation and pre-evaluation failure JSON is retained in a separate
`preparation-SCHEME-RELEASE-ATTEMPT` artifact; common build logs and timing/status
records live in `shared-dependencies-ATTEMPT`. This is supplemental GitHub retention,
not a claim that a failed preparation produced a complete portable evaluation.
OpenSSL preparation generates its mandatory headers and
builds the required `libcrypto.a`, without compiling unused `libssl.a`. This does
not remove library or adapter checks, reuse prior measurements, or enable an
automatic cross-run dependency cache. The collection-only workflow's optional
`shared_dependency_check` selects four real consumers: standard and research EC,
standard ML-KEM, and research Frodo, one configuration each. It overrides the
individual selection inputs, exercises both common libraries twice and never
publishes. Its normal mode retains the requested single selection.
GitHub-hosted timings have their
own recorded host profile; they are not substituted for a controlled reference
machine. Downloads expire after 30 days; retain valuable evidence in the repository
or durable hashed storage before expiry. This manual workflow does not deploy the
live site. For deliberate measurement and transfer of reviewed main implementations,
see [the website publication workflow](PUBLICATION.md).

## Explicit setup and variable-length protocols

For an existing `scheme.json` + `protocol.json` package using the preserved typed
protocol interface:

```sh
python3 -m crucible_schemes evaluate-protocol path/to/package \
  --include path/to/include --library path/to/libcrypto.a \
  --dependency-evidence path/to/artifact.json --output .local/protocol-graphs
```

Omit dependency arguments for self-contained native code. The command archives the
package, builds it, performs 30 complete-flow attempts per configuration/scenario,
audits every trace and produces `dashboard.html`, communication accounting and
graph observations. `report-evaluation` can also regenerate this bundle.

This path supports generated/provisioned setup, explicit transfers, cached public
inputs and finite reuse, including variable lengths. Declared exact sizes and
bounds remain distinct from observed means/maxima. Failed flows are retained.
Its separate process-per-call profile measures first-call runtime and process RSS;
it does not supply steady-state KEM throughput, companion stack or Massif graphs.
The flow renderer and observation schema remain distinct from the catalogue
dashboard. Unifying those views and the live website is still separate work.
