# Shared preparation within one deliberate run

The two manual workflows compile each required pinned common dependency once,
then share that build with their measurement jobs. This replaces six OpenSSL and
eight liboqs preparations in a full 14-binding batch with one of each. It does not
reuse measurements or KAT results. No persistent cache, push trigger, schedule,
publishing credential or automatic fallback was added.

Sharing applies only when at least two selected jobs actually use the same
dependency. Singleton consumers use the original fresh inline build, without
artifact or compatibility-check overhead. If no dependency repeats, preparation
is skipped entirely. A mixed batch prepares only the repeated dependencies;
singleton jobs still wait at that batch's preparation barrier. A failed requested
shared handoff never falls back to an inline build.

## Trust and identity

`scripts/prepare_shared_dependencies.py` resolves the selected implementations,
downloads the existing pinned archives and runs the existing builders. It exports
archive SHA-256 values as job outputs only after all required builds succeed.
Consumers get these values through `needs.dependencies.outputs`; an artifact's
own manifest cannot authenticate itself. Download uses a pinned action, the
current workflow run and an artifact name containing the exact attempt. There
is no search for the latest successful build. Rerun **all jobs**, not only failed
consumers or the publisher, or start a new manual dispatch.

Each tar contains the complete source/build tree and a versioned manifest binding:

- Repository, commit, run, attempt and complete measurement-producer fingerprint.
- Exact absolute root, dependency recipe and original build-record digest.
- Every regular file's bytes, size and mode; directories and safe relative links.
- Original commands/flags, library digest and generated/source headers, through
  the original build record and complete inventory. The liboqs KAT binary and
  its pinned expected table are included.
- Build-host identity and a separate strict compatibility fingerprint.

Archives restore under `RUNNER_TEMP/crucible-run-dependencies/RUN/ATTEMPT` on
Linux x86_64. A different resolved path fails: receipts are never rewritten to
pretend a relocated build is identical. Existing destinations, duplicate or
unexpected members, traversal, escaping links, hardlinks and special files fail.
Archive digest and metadata are checked before extraction; all restored bytes
are checked before executing a KAT or building a consumer.

Compatibility compares the runner image, operating system release, libc,
installed package versions, compiler/tool binary hashes and versions, compiler
target/macros, and compiler/system header content. Compiler, flag and toolchain
environment overrides are rejected. Drift deliberately fails instead of silently
rebuilding under a different identity. These strict checks can cause a dispatch
to fail during runner-image or package rollouts; a fresh complete dispatch is
the initial recovery policy.

CPU model and kernel remain build-host observations, separate from the consumer's
measurement-host profile. OpenSSL uses `linux-x86_64`; liboqs uses
`OQS_OPT_TARGET=generic` with `OQS_DIST_BUILD=OFF`, checked in the actual CMake
cache. The pinned [liboqs compiler configuration](https://github.com/open-quantum-safe/liboqs/blob/5a1a854b0dc9f2141bdc771c555ee60c37950183/.CMake/compiler_opts.cmake)
uses compiler defaults for generic x86_64, rather than `-march=native`. Its
[feature detector](https://github.com/open-quantum-safe/liboqs/blob/5a1a854b0dc9f2141bdc771c555ee60c37950183/.CMake/detect_gcc_clang_intrinsics.c)
reports compiler feature macros, not a runtime CPU feature query. Fresh consumer
KATs additionally exercise the restored executable/library on that consumer.

## Measurements and failure evidence

Every liboqs consumer executes all 15 existing upstream KATs, retaining its own
receipt. Frodo/HQC/McEliece derived libraries and native sntrup preparation remain
local and configuration-bound. Sampling stays at 100 observations per operation,
with fresh memory workers and all existing instrument attempts. Complete-report
auditing and the separate clean publisher are unchanged.

A successful portable bundle contains `support/shared-dependency.json`, including
the original manifest, build-host/toolchain provenance, archive digest and consumer
selection. It also contains this consumer's preparation timings and KAT receipt.
Common build logs, status, archive sizes and timings remain in the run's shared
artifact; failed restoration/KAT JSON remains in a separate preparation artifact.
These GitHub artifacts expire after 30 days. A failure before evaluation is not
misrepresented as a complete evaluation, and does not delete older publications.

## Cost and validation limits

There is an extra preparation barrier, runner startup, archive upload/download,
extraction and inventory/toolchain hashing. Whole trees preserve evidence and
support derived source builds, at the cost of larger transfers. The first version
downloads the combined selected-dependency artifact in each consumer. Splitting
transfers by dependency is a possible refinement after measuring this overhead.

Build count is reduced from 14 to 2 for the full batch; this is **not** a measured
wall-time speedup. Compare summed runner work and elapsed workflow time separately.
Preparation records download/build/pack timing and archive bytes; consumers record
environment verification, restore, KAT and measurement timings. The collection-only
four-consumer check exercises both libraries twice before any deliberate publication.
