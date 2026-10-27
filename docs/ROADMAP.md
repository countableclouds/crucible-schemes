# Implementation sequence

1. Preserve exact constructions, parameter tuples and stage routes for all eight
   current families, including separate published references. Complete.
2. Calculate declared communication/storage records for every imported tuple;
   keep unresolved encodings explicit. Complete initial import.
3. Reuse the audited native interface and receipts for ML-KEM and RFC9180 DHKEM.
   Connect the remaining published and existing research native implementations.
4. Port the Python research constructions faithfully, with deterministic vectors
   or differential checking against the preserved reference. Optimized timing
   does not inherit the reference's correctness by assertion.
5. Add code/data footprint, explicit setup/preparation workload support, and
   memory profiles with coherent scopes. Working RAM remains a required goal.
6. Store attack code, dependency locks and reproducible run records by exact
   construction, game and configuration. Keep all useful results; choose the
   current best within an explicit comparison profile.
7. Connect validated projections to Crucible. Deploy trusted benchmark workers
   separately from the website and from ordinary pull-request checks.

No hourly schedule is enabled by this repository. The research record format is
ready for hourly investigations or other run lengths when explicitly scheduled.
Security estimation and deep correctness assessment remain separate workstreams.
