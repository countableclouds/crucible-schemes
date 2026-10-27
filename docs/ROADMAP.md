# Implementation status and next work

## Working now

- Separate packages for all eight current families, exact construction identities,
  declared domains, configuration hashes and independent stage routes.
- Primitive communication accounting for all 395 current configurations, including
  fresh delivery, cached recipient keys and reuse. Native pilots cross-check
  complete object lengths for 262 configurations.
- Pinned dependency builders, native adapters, numeric receipts, read-only audits
  and whole-executable footprint records. Every published reference configuration
  and every DH, Frodo, HQC and Classic McEliece research tuple has a pilot.
- Fifteen pinned liboqs known-answer checks; deterministic differential checks for
  all 50 DH and all 80 Frodo research tuples. Honest exchanges in the remaining
  pilots are useful smoke evidence but do not replace independent conformance.
- Separate stack-watermark and process-RSS measurements, plus a reproducible Linux
  Massif profile for coherent heap-and-stack observations. Five configurations
  have two attempts for each of the three operations.
- A new-scheme scaffold and audited resource projection for the website, with
  exact large integers and explicit missing values.
- Two archived proposals, two attack packages and one narrowly scoped local
  attack reproduction with public instances and a separate verifier.

## Next native ports

| Construction | Tuples | Remaining work |
|---|---:|---|
| Compressed-curve research | 50 | Fix the private scalar codec, preserve curve/subgroup checks and exact KDF, then compare against the reference. |
| Reduced-degree ML-KEM research | 6 | Preserve custom degree, domain separation, packing, sampling and rejection; published ML-KEM timing is not a substitute. |
| sntrup research | 27 | Pin its exact reference source and preserve the modified distribution and decoding. |
| RSA research | 50 | Specify the complete private-key encoding, including validation/certificate data; preserve the exact key sampler and prime checks. |

Each port should acquire deterministic or differential conformance evidence
before its resource results are promoted beyond pilot status. HQC/McEliece
research adapters reuse the preserved parameter substitutions; further independent
conformance checking is still valuable.

## Work needed for mature comparisons

1. Choose controlled deployment profiles and run the full sample plans on stable
   machines. Keep portable and optimized builds distinct. Current pilots use only
   six measured sequences per operation and uncontrolled hosts.
2. Extend memory coverage to all selected configurations and add a constrained
   target profile with complete accounting if an actual RAM-fit bound is required.
   Massif, process RSS, stack and executable size remain different quantities.
3. Connect the frozen explicit-setup and variable-length protocol interfaces to
   the new catalogue/export path. The automatic wrapper currently accepts fixed
   encodings and no separately delivered setup; it rejects other cases.
4. Connect reviewed projections to the website's four views. Keep measurement
   workers separate from web requests and ordinary contribution checks.
5. Add an isolated submission service and independently controlled checkers before
   running arbitrary attack submissions. The local example runs trusted code.
6. Commission independent cryptanalytic, correctness and side-channel review.
   A complete resource profile is necessary evidence, not a deployment verdict.

No hourly schedule is enabled. The storage layout accepts hourly investigations
or other run lengths, with actual duration recorded when known. No security bits
or negligible correctness-failure probabilities are inferred from benchmarking.
