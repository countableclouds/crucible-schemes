Three-use-case assumptions architecture model

Decision and implementation plan: docs/ASSUMPTIONS-MODEL.txt.
Authorable presentation data: experience.json.
Reusable new-claim and objection writing guide: CONTRIBUTE.txt.
Shared product reading template: template.html.
Generated inline preview: reports/assumptions-model/three-use-cases.html.

Rebuild or verify:
  python3 scripts/build_assumptions_model.py
  python3 scripts/build_assumptions_model.py --check

The builder validates the original assurance bundle and exact source records,
pins the source explanation notes, and enriches the design data for display.
It does not add an attack, estimate a new bound, review a claim or publish data.
The experience format is a prototype content format, not a production API.

The three cases are one actual reduced research attack bound, one explicitly
illustrative full-KEM hardness restatement, and one actual conditional HQC
correctness argument. Proposed challenge scenarios are never actual findings.
Premise reading copy is authored once and reused by exact source identity.
The same template displays all cases without case-specific rendering branches.

No package installation or submitted-code execution is needed. CAT integration
already exists separately; this iteration reuses its architectural lessons and
records the decision to keep it an optional analysis backend.

Validation performed:
  - Source bundle and record hashes, original assurance validation, source-note
    hashes, deterministic generated-output check and JavaScript syntax check.
  - Existing research audit; no existing scientific record was changed.
  - Explicit checks of the no-extra-premise attack, illustrative restatement
    status, and both HQC premises' 66 direct uses.
  - Browser checks of all three reader and research views, all twelve challenge
    stage selections, and a shared premise disclosure; no console warnings or
    errors recorded in those checks. No horizontal overflow at the observed
    1480px content width.
  - Responsive CSS is present. Automatic approval review blocked changing the
    browser viewport because that setting change was not explicitly requested;
    smaller breakpoints were not visually tested in this iteration.

The first earlier assumptions sketch had its own separate narrower-layout checks;
those results do not certify this new template. These are UI/content checks,
not independent mathematical review or proof of the proposed backend behavior.
