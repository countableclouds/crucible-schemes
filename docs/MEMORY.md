# Memory measurement contract

Memory is required for a mature resource profile. It determines feasibility on
constrained devices and concurrency limits on servers. Serialized key length,
stack usage, heap allocations and process RSS answer different questions.

The target operation measure is the maximum simultaneously live memory required
by the operation and explicitly retained state under a named deployment profile.
Include caller input/output buffers exactly once. Document library/runtime state,
allocator overhead, stack accounting, shared constants and excluded instrumentation.

Existing instruments provide observed stack high-water marks and whole-process
peak resident memory. Neither is all algorithm working RAM. Do not subtract an
unrelated process baseline or add independently measured maxima and label the
result an exact simultaneous peak.

An instrument should track allocations and stack activity in the same execution,
or use a fixed-memory target whose measured footprint has complete accounting.
Sampled tools must state sampling limits. A conservative
sum of separately observed peaks can be useful only when labeled as a bound for
the observed executions, with complete component coverage; it is not a proven
worst-case bound over all randomness and inputs.

Memory instrumentation can change timing. Collect performance in the normal
build and memory in the instrumented build, connecting both to the same source
and configuration while retaining separate build identities. A single exact
working-RAM requirement remains unspecified; each measured quantity is named by
its actual scope even when all configurations have observations.

The implemented `linux-massif-worker-v1` profile now measures heap and stack in
the same execution. It reports the largest sum within a recorded snapshot, not
the sum of independent component maxima. It includes the entire single-operation
worker lifecycle. Use `python3 -m crucible_schemes memory PACKAGE --build BUILD
--output NEW_DIRECTORY`, then `audit-memory NEW_DIRECTORY/memory.json`.

This closes an instrumentation gap but does not manufacture an all-memory scalar:
Massif's stack starts at zero, allocator overhead is partly estimated, static
storage and direct mappings are not fully included, and observed peaks are not
worst-case proofs. The profile file carries these limits into every receipt.
Physical process RSS and executable footprint remain separate measurements.
The manual documents these distinctions and snapshot limitations:
https://valgrind.org/docs/manual/ms-manual.html

`linux-massif-worker-v2` keeps the numeric snapshot limit and peak-inaccuracy
setting, but records detailed allocation trees every 1,000 snapshots and at the
peak, at depth four. Those trees explain allocation sites; they do not define
the scalar quantity. This avoids the very large attribution traces produced by
v1 with OpenSSL. A 32 MB output-file limit bounds the artifact. Unparseable or
failed traces are retained as errors and are never promoted to numeric results.
The `memory` command defaults to v2; pass `--profile linux-massif-worker-v1` to
reproduce the earlier instrument settings.

New evaluations use the v3 platform-specific RSS collector described in
[MEASUREMENT-PROFILES.md](MEASUREMENT-PROFILES.md). Archived Linux v1/v2
`getrusage` peaks can include pre-exec launcher memory; those unchanged receipts
are historical observations, not clean native-executable RSS. The v3 Linux
collector reads current-mm `VmHWM`, fails closed when unavailable, and preserves
the matching baseline alongside rather than subtracting it. The v2 8 MiB stack
companion uses that runner; the old v1 probe is retained for old builds.

The original guarded 1 MiB stack probe cannot accommodate key generation for
the three largest published McEliece configurations. Those probe failures remain
in the original receipts; ordinary process RSS and native timing are unaffected.
The companion `native-stack-watermark-8m-v1` profile uses an 8 MiB guarded stack.
Its C source differs only in that capacity, and the build recompiles the same
adapter and links the same dependencies. The probe control checks a known
16 KiB stack allocation before collection. Five fresh-input trials per operation
produce stack observations; its instrumented process RSS and elapsed time never
enter ordinary runtime/RSS graphs. The 8 MiB capacity is an instrumentation
limit, not a reported scheme memory requirement.

Run `python3 scripts/run_stack_matrix.py MATRIX_DIRECTORY` after native matrix
collection. `--resume` audits and retains prior attempts. The `stack8m/stack.json.gz`
records are independently checked by the export pipeline and appear as a
separate profile from the old 1 MiB probe and Massif's coherent heap + stack.

The saved Linux pilot covers ML-KEM-512, FrodoKEM-640-SHAKE, HQC-1, sntrup761 and
Classic McEliece 348864, with two attempts per operation: 30 successful attempts.
It was run on the GitHub-hosted runner identified in
`evidence/linux-memory-pilot-v1/github-run.json`. This is a repeatable instrument
profile, not a controlled comparison machine or coverage of every parameter set.

The later full matrix in `evidence/runs/linux-reference-v2` covers all 395
configurations with five ordinary RSS trials, five 8 MiB stack-probe trials and
two Massif v2 trials per operation. All 5,925 companion stack attempts and all
2,370 Massif v2 attempts completed successfully. The largest observed companion
stack footprint was 1,892,752 bytes for published McEliece 8192128 key generation.
These complete schedules establish measurement coverage, not worst-case bounds.
The original 1 MiB probe failures, four completed local Massif v1 configurations
and diagnostic traces from the interrupted v1 collection remain available.
