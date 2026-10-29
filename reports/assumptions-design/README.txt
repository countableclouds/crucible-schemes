Assumptions reading design — 29 October 2026

Design proposal: docs/ASSUMPTIONS-EXPERIENCE.txt.
assumption-reader.html is an inline, self-contained interaction sketch.
It is a fragment; use the visualization skill's render.py for a standalone
browser preview. It has no network calls and performs no publication actions.

The prototype opens the finite-XOF transfer premise, with Explanation, Evidence
and Used by reading sections. Back to the correctness argument reveals the two
premises; either opens its own statement. The existing explanation note is
shown as a labelled excerpt. The hosted website has not changed.

Evidence source: countableclouds/crucible-schemes at
de5b8e233faec810d32edddc0d3fe219393a8626
  reports/assurance/bundle.json
  research/justifications/hqc-agreement-v1.txt

The two exact premise strings are copied from that source, and the 66 direct
uses of each premise are present there. The selected first correctness claim
is agreement-v1-6b80839ec2bfc4a630c6 with conditional failure bound 2^-407.
No independent review or new experiment is claimed. Other prose is proposed
presentation copy. The prototype does not implement the proposed storage,
statement authoring, review workflow or website imports.

Read-only website context inspected:
jz-lu/crucible checkout at
8c4da286c1226168866adf0fd9363bfff5341cb2
  web/assumptions.js, web/app.js, web/index.html, web/styles.css
  crucible/notebook.py, crucible/notebook_graph.py
  docs/assumptions-sheets.txt, docs/assumption-catalogue-proposal.txt

Checks performed for this sketch:
  - Exact displayed premise text and 66-use counts checked against the bundle.
  - JavaScript syntax check and existing research artifact audit passed.
  - Browser navigation through explanation, evidence, uses, result and note.
  - Layout inspected at 736px and 320px content widths, without horizontal
    overflow; no browser errors/warnings recorded during the tested path.
These are UI/content checks, not mathematical review or a backend integration.
