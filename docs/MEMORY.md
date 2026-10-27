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

The next portable instrument should track allocations and stack activity in the
same execution, or use a fixed-memory target whose measured footprint has a
complete accounting. Sampled tools must state sampling limits. A conservative
sum of separately observed peaks can be useful only when labeled as a bound for
the observed executions, with complete component coverage; it is not a proven
worst-case bound over all randomness and inputs.

Memory instrumentation can change timing. Collect performance in the normal
build and memory in the instrumented build, connecting both to the same source
and configuration while retaining separate build identities. Until coverage is
complete, the working-RAM field remains missing and component views stay usable.
