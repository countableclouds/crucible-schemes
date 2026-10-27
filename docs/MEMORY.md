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
and configuration while retaining separate build identities. Until coverage is
complete, the working-RAM field remains missing and component views stay usable.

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

The saved Linux pilot covers ML-KEM-512, FrodoKEM-640-SHAKE, HQC-1, sntrup761 and
Classic McEliece 348864, with two attempts per operation: 30 successful attempts.
It was run on the GitHub-hosted runner identified in
`evidence/linux-memory-pilot-v1/github-run.json`. This is a repeatable instrument
profile, not a controlled comparison machine or coverage of every parameter set.
