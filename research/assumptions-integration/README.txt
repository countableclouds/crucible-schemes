Crucible website-context preview
30 October 2026

Entry: reports/assumptions-integration/index.html#scheme/mlkem
Build: python3 scripts/build_assumptions_integration.py
Check: python3 scripts/build_assumptions_integration.py --check
       node scripts/check_assumptions_integration.cjs

This is a local clickable integration proposal, not a deployed website or an
API implementation. It copies the actual current website's logo, typography,
base stylesheet, notebook stylesheet and four-card scheme-overview structure.
site-source.json pins those assets to website commit
8c4da286c1226168866adf0fd9363bfff5341cb2. The website worktree was read only.

The resource values and research references are real repository exports. The
preview covers ML-KEM compressed-research-v4, HQC modeled-research-v3 and RSA-KEM
v4, with 122 exact stage/configuration bindings. It does not substitute these
research constructions for standardized KEM parameter sets. Timing uses one
matching Linux ARM64 profile throughout; memory uses one matching Massif profile.
Missing attack/correctness evidence is shown as a coverage gap. The current
resource website has additional metric choices; this prototype focuses on the
evidence interactions rather than cloning every existing control.

Three paths to try
------------------
1. ML-KEM overview -> Security -> Why this value? -> Read the argument.
   The full reading page keeps the scheme context and exposes exact statements,
   proof sources, premises and related research notes progressively.
2. HQC Evidence & assumptions -> Honest correctness -> select both premises.
   The curve displays the 66 conditional bounds. Either premise can be opened
   as its own reading page, with exact scope, challenges and all reverse uses.
   Withholding either premise removes those routes from this display; unrelated
   resource/attack records stay available. Selection is not verification.
3. RSA Evidence & assumptions -> Scheme security -> read an argument.
   Follow the reduction and hardness template, then the shared permutation lemma
   and its correctness applications. Missing numerical inputs remain missing.

Contributing from a reading page
-------------------------------
Challenge this statement opens a note composer linked to the exact statement
hash. Question this reasoning links to the exact argument hash instead. Notes
can challenge, support, explain or reproduce. The author provides the claim,
reasoning and scope/premises. A general new-statement draft is also available.

Save draft in this preview only appends to in-memory state in the current tab;
refresh clears it. It makes no network request and creates no real note, review,
refutation, submission or graph change. No submitted code is executed. The
Content Security Policy also blocks network connections and form submissions.
This keeps the proposed interaction reviewable without touching hosted data.

Production integration points
-----------------------------
Keep the existing scheme catalogue and resource-publication flow. Replace the
overview's View assumptions destination with the three-view evidence hub. Add
an exact claim/argument reference to graph points. Route statement readers by
immutable reference and preserve the scheme/stage return context. Reuse the
existing notebook editor/publication controls for evidence-about notes; store
those links separately from argument premises. Review and graph-admission policy
remain server-owned. Support alternate arguments without merging their premises.

The browser receives a projection of exact references, scopes, quantities and
display eligibility. Repo artifacts remain downloadable and citable; the
website renders authored prose. This prototype's hash routes and in-memory note
objects are demonstration contracts, not a replacement for production APIs.

Validation
----------
The exporter validates the scientific bundle, hashes the resource export and
checks copied website assets. Pure-JavaScript tests check resource fixtures,
source identities, premise-sensitive 55/121 result counts, the 66-result HQC
dependency effect, zero correctness bounds and absent numerical RSA security.
Browser QA on 30 October 2026 used the actual Chrome viewport (1512 px). The
overview was inspected visually without horizontal overflow. The graph-point
explanation and reading page, HQC 0 -> 66 -> 0 premise-selection flow, shared
assumption uses, exact-scope disclosure, RSA security reading page, RAM and
operation selectors, and excluded stage-6 attack explanation were exercised.
Both statement-targeted and argument-targeted notes were saved as local test
drafts and their exact references inspected. A reload cleared the test drafts.
The browser reported no console warnings or errors during these checks.

Narrow-viewport and assistive-technology behavior have not been checked. This
prototype intentionally has no authentication, persistent note storage, review
service, graph-publication endpoint or production routing integration.
