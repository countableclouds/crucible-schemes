Assumptions authoring draft — 30 October 2026

Contract: docs/ASSUMPTIONS-DRAFT.txt
Reader: reports/assumptions-draft/reader.html
Format/validator: crucible_security/research_formula.py
Instantiations/exporter: crucible_security/assumptions_draft.py
Regression and mathematical sanity checks: tests/test_research_formula.py

Rebuild with python3 -m crucible_security.assumptions_draft.
Check committed outputs with the same command followed by --check.
CI performs that deterministic check without running CAT or proposal scripts.

rsa-argument.txt supplies the shared algebraic reasoning and an explicitly
idealized reduction. It is not a concrete-SHA-256 security proof. Open inversion
hypotheses and reduction gate costs are not filled with numerical guesses.

cat-application.txt describes the finite cost/success premises and exact target
transfer. Native points do not become common KEM bounds by accepting premises.

The earlier assurance bundle is imported by exact hash and is not overwritten.
HQC claims and reduced ML-KEM attack values are preserved. New RSA correctness
records state supplied mathematical agreement arguments, not an audit of compiled
implementations. All independent-review counts remain zero.

scenario-hqc-refuted.json is explicitly hypothetical. It demonstrates removing
66 dependent routes without changing unrelated evidence, not an actual finding.

This draft extends the scientific data model behind the previous interface
model. It does not edit the website worktree, publish a note or deploy anything.

Reading-document QA: generated content, unique section anchors, local links and
closed technical disclosures are checked in tests. Browser visual inspection
was not completed: its URL policy rejected a local file: navigation. No browser
preference or viewport was changed. A local HTTP-server attempt also hit the
execution sandbox's socket restriction; it was not running or publicly exposed.
