# Implementation status and next work

## Working now

- Separate packages for all eight current families, exact construction identities,
  declared domains, configuration hashes and independent stage routes.
- Primitive communication accounting for all 395 current configurations, including
  fresh delivery, cached recipient keys and reuse. Native operations cross-check
  complete object lengths for every configuration.
- Pinned dependency builders, native adapters, numeric receipts, read-only audits
  and whole-executable footprint records. Every published reference configuration
  and every research tuple has a complete standard measurement run: 100 timed
  observations per operation, totaling 118,500 operation observations.
- Fifteen pinned liboqs known-answer checks; deterministic differential checks for
  all DH, Frodo, custom EC, reduced-degree ML-KEM, sntrup and RSA research tuples. Honest exchanges in the remaining
  pilots are useful smoke evidence but do not replace independent conformance.
- Separate stack-watermark and process-RSS measurements for all 395 configurations,
  plus coherent tracked heap-and-stack observations. Five RSS and companion stack
  trials and two Massif trials per operation completed for every configuration.
  Earlier instrument failures remain visible alongside the wider stack probe.
- A new-scheme scaffold, audited resource projection and self-contained four-view
  dashboard, with exact large integers, explicit missing values and strict
  platform/profile selection. CI regenerates the exported data and dashboard.
- Independently selectable implementation revisions, archived source identities
  and pairwise comparisons of selected resource metrics. A second DH implementation
  passed conformance at all 50 configurations and has standard measurements at
  three, alongside new reference measurements. Missing evidence never falls back
  to another implementation. Side-channel resistance is outside this baseline.
- Browser review of the standalone dashboard, including implementation switching,
  pinned comparisons, metric selection and absent measurements.
- A single-command implementation-to-graphs workflow with pinned plans, automatic
  supported memory collection, portable evidence links and read-only regeneration.
  GitHub can dispatch new measurements and download the resulting graphs; ordinary
  validation also publishes the regenerated archived dashboard as an artifact.
- A single-command explicit-flow workflow for setup and variable-length protocols,
  retaining its separate first-call/process-RSS profile and observation schema.
- Two archived proposals, two attack packages and one narrowly scoped local
  attack reproduction with public instances and a separate verifier.

## Native coverage complete

All 395 configurations now have the full reference resource plan on the documented
Linux ARM VM, in addition to the earlier macOS pilots. RSA and EC private object encodings
are specified in [PRIVATE-KEY-ENCODINGS.md](PRIVATE-KEY-ENCODINGS.md), with the
complete import and validation cost inside each operation. HQC/McEliece adapters
reuse preserved parameter substitutions; further independent conformance checking
remains valuable.

## Work needed for mature comparisons

1. Add controlled deployment profiles on stable physical machines and other
   architectures. The complete local matrix uses a shared, OS-managed host and a
   dedicated VM; its full sample plan does not make it an isolated benchmark.
   Keep portable and optimized builds distinct and assess optimization effort.
2. Add a constrained target profile with complete accounting if an actual RAM-fit
   bound is required. Current memory coverage is complete for the named
   instruments, but Massif, RSS, stack and executable size remain different quantities.
3. Unify the explicit-flow observations with the newer catalogue dashboard. The
   explicit-flow workflow already produces graphs, but its first-call/process-RSS
   profile remains separate from the fixed-encoding warm KEM and companion memory
   profiles. Do not conflate these different execution boundaries.
4. Connect the reviewed projection to the live website's four views. Dashboard
   arithmetic, evidence selection and the implementation-comparison flow are tested.
   Keep measurement workers separate from web requests and ordinary contribution checks.
5. Add an isolated submission service and independently controlled checkers before
   running arbitrary attack submissions. The local example runs trusted code.
6. Commission independent cryptanalytic, correctness and side-channel review.
   A complete resource profile is necessary evidence, not a deployment verdict.

No hourly schedule is enabled. The storage layout accepts hourly investigations
or other run lengths, with actual duration recorded when known. No security bits
or negligible correctness-failure probabilities are inferred from benchmarking.
