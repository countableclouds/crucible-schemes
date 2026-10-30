# Crucible schemes

Private working repository for parameterized KEM implementations, reproducible
resource measurements, research notes and attack artifacts. This is an evaluation
workbench, not a production cryptographic library or NIST certification.

Each of the eight scheme families has a package in `schemes/`. Published reference
constructions and research variants have separate releases. A configuration is
identified by its exact parameters and construction; a stage is only a reference
to that configuration. Reordering stages does not change scientific identities.

The current catalogue contains 14 construction releases and 395 configurations.
Every configuration has a reference implementation with complete encoding declarations, native serialized-length
checks, 100 timed observations per operation, five fresh-process memory trials,
five companion stack trials and two tracked heap-and-stack trials per operation.
That includes all 16 published reference configurations and all 379 research
configurations. The full matrix uses a documented local Linux ARM virtual machine;
these are reference measurements, not controlled bare-metal performance rankings.
Earlier pilots and failed instrumentation attempts remain archived. See the
generated [coverage table](docs/COVERAGE.md) and [measurement profiles](docs/MEASUREMENT-PROFILES.md).

Open [the self-contained dashboard](reports/dashboard.html) from a local checkout
to explore the four views. Runtime and memory share the Computation view, with
separate quantities and machine profiles. Exact values, parameter identities and
source evidence accompany the graphs. The resource and dashboard exports are
recomputed and checked in CI.

For a new measurement, `python3 -m crucible_schemes evaluate SCHEME --output
NEW_DIRECTORY` runs the standard implementation-to-graphs workflow. Supply the
release, implementation and local dependency artifact as needed; without a tuple
selection it follows the stage route. The output includes a portable dashboard,
audited evidence and explicit collection outcomes. See [WORKFLOW.md](docs/WORKFLOW.md)
for memory options, GitHub dispatch and explicit protocol-flow packages.

Implementations can now be selected independently of the construction and its
parameters. The dashboard can pin two configurations or implementations and
compare their selected resource metrics, showing dominance, tradeoffs or missing
evidence. Historical records retain their own implementation snapshot. See
[the iteration and comparison contract](docs/COMPARISON.md). Side-channel
resistance is outside this evaluation baseline.
The alternative DH implementation has conformance checks at all 50 configurations
and standard resource measurements at three; its remaining measurements are shown
as missing, independently of the reference implementation's coverage.

The earlier Nonlinear Boundary Actions and Compact Transfer Actions proposals are
retained in [research/proposals](research/proposals/README.md). Two attack packages
are stored with exact games and configuration identities; the small-stage HQC
example has a local three-instance reproduction. No global best-attack claim is
made. Notes and future investigations live alongside their code and evidence.

The [known-attack-bound preview](reports/security/dashboard.html) supplies a common
classical IND-CCA experiment, exact elementary-gate budgets and linked arguments.
The default uses RAM gate accounting, with separate computation and bit-transfer
counts; see [the precise model](docs/RAM-GATE-MODEL.txt). The 75% win threshold is
fixed. Historical circuit bounds transfer only through an explicit argument.
Its 306 proof records cover 206 configurations; all 14 constructions have an
assessment of the remaining proof obligations. Independent review is pending.
The [feasibility investigation](docs/SECURITY-FEASIBILITY.txt) explains where
rigorous curves are useful and why practical estimates also need qualified evidence.
Run `python3 -m crucible_security build --output .local/security-preview` to
regenerate it. [SECURITY-MODEL.txt](docs/SECURITY-MODEL.txt) specifies the model,
and [PROPOSAL-REPOSITORY.txt](docs/PROPOSAL-REPOSITORY.txt) explains how a proposal
can reference a committed package containing its implementation, proofs and notes.
These tools produce local artifacts and CI previews; hosted security integration
is described in [SECURITY-WEBSITE.txt](docs/SECURITY-WEBSITE.txt).

The [evidence architecture proposal](docs/EVIDENCE-ARCHITECTURE.txt) now has a
working [CAT/correctness/assumptions preview](reports/security/evidence/dashboard.html).
A pinned CryptAttackTester build produced 80 native decoding predictions across
all 55 McEliece configurations and four small circuit calibrations. All 14
releases have an explicit compatibility assessment. These qualified predictions
remain separate from the common KEM proof graph; they add no unconditional
security bounds. See [the experiment notes](research/runs/cat-v1/NOTES.txt) and
[backend reproduction instructions](integrations/cryptattacktester/README.txt).
Run `python3 -m crucible_security build-evidence --output .local/evidence-preview`
to rebuild the saved-data projection without running third-party code.

The [conditional assurance contract](docs/CONDITIONAL-ASSURANCE.txt) adds
versioned premises, transitive dependencies and separate review decisions.
Its [interactive preview](reports/assurance/dashboard.html) includes 119
instantiated correctness records and five new qualifying gate-count bounds
for reduced-message ML-KEM research stages. The 66 HQC correctness bounds
require two visible model-transfer conjectures; CAT predictions remain native
evidence until a complete KEM conversion is supplied. Rebuild with
`python3 -m crucible_security.assurance_report --output .local/assurance-preview`.
These supplied arguments await independent review. Proposal annexes preserve
the complete premise/claim closure without changing resource measurements.

The [justification workflow](docs/JUSTIFICATION-WORKFLOW.txt) makes readable
partial arguments the central research contribution: state a claim, explain
the reasoning, identify assumptions, and preserve supporting and opposing
evidence. A reusable [AI authoring prompt](research/justifications/author-prompt-v1.txt)
and three worked notes use the existing claim graph. Attack implementations
remain flexible; neither a CAT port nor a formal proof is required to contribute
a useful note. Comparable graph points still require explicit cost and success
semantics.

The [assumptions authoring draft](docs/ASSUMPTIONS-DRAFT.txt) now instantiates
that formula across attack curves, scheme-security reductions and correctness.
Open the [readable worked examples](reports/assumptions-draft/reader.html).
The executable draft keeps statements, alternative arguments and evidence-about
links separate; it includes explicit CAT cost/success/transfer premises, the
existing conditional HQC bounds, and RSA agreement plus an idealized-KDF
reduction sharing one algebraic lemma. Numerical RSA hardness, full reduction
gate accounting and concrete-hash transfer remain open. These are supplied
research records, not independent acceptance or a deployed website integration.
Check generated outputs with `python3 -m crucible_security.assumptions_draft --check`;
omit `--check` to rebuild them.

The [website-context preview](reports/assumptions-integration/index.html) places
these records inside the current Crucible scheme layout: graph point → argument,
scheme → evidence hub, shared premise → dependent results, and statement or
argument → research-note draft. It uses actual resource/evidence exports and
copied website assets; its note actions are local demonstrations. See the
[integration notes](research/assumptions-integration/README.txt).

Run commands from a source checkout with Python 3.12 or newer. The Python layer
orchestrates measurement; cryptographic timings come from compiled native code.

```sh
python3 -m crucible_schemes list
python3 -m crucible_schemes validate
python3 -m crucible_schemes parameters ml-kem --release fips203-oqs016-v1
python3 -m crucible_schemes costs ml-kem --release fips203-oqs016-v1 \
  --configuration ml-kem-fips203-oqs016-v1-ml-kem-512
python3 -m crucible_schemes stage-costs frodokem --output .local/frodo-costs.json
python3 -m unittest discover -s tests -q
python3 scripts/build_reports.py --output .local/resources
```

`costs --parameters parameters.json` accepts an exact parameter tuple independently
of any route. The imported releases admit their frozen tuples. New packages can
declare a constrained domain and bounded integer size formulas; this does not
certify mathematical admissibility or correctness beyond the declared rules.

Communication counts complete primitive objects. The default assumes fixed public
parameters built into both implementations; certificates, protocol negotiation and
software distribution are outside that boundary. Other setup profiles must charge
their actual delivery. Secret-key storage is not working RAM.

The preserved `evaluation/` kit supplies native C interfaces, serialized operation
boundaries, warmed/first-call profiles, raw numeric receipts, read-only auditors
and a graph renderer. Existing ML-KEM and RFC9180 DHKEM receipts are retained with
their original identities. The source snapshot in `upstream/` contains the current
research implementations and their local dependencies, with file hashes.

Native research coverage includes every current research tuple, including the
complete private-key encodings for RSA and custom curves. In particular, the family
directory named `dhkem-x25519` also contains a distinct custom-curve research
release; its published `1` release is the actual RFC9180 X25519 construction.

The frozen kit is tested with Clang on macOS and Linux. Its strict-warning GCC
build currently rejects compact formatting in the archived C sources; Linux CI
selects Clang explicitly and receipts identify the actual compiler. Fixing that
archive would require a new producer revision, not rewriting old evidence.

See [reproduction commands](docs/REPRODUCING.md), [adding a scheme](docs/AUTHORING.md),
[the contract](docs/CONTRACT.md), [memory methodology](docs/MEMORY.md),
[website integration](docs/WEBSITE.md), [research records](research/README.md)
and [remaining work](docs/ROADMAP.md). Measured, declared, claimed and missing
evidence remain distinct. The resource export is ready for integration; this
repository has not changed or deployed the Crucible website.

The [assumptions page design proposal](docs/ASSUMPTIONS-EXPERIENCE.txt) explains
how individually citable statements inside research notes could connect scheme
arguments, graph points and objections. An [interactive reading sketch](reports/assumptions-design/README.txt)
uses existing conditional HQC evidence; it is a proposed interface, not a deployed change.
The subsequent [three-use-case architecture model](docs/ASSUMPTIONS-MODEL.txt)
covers attack-cost points, scheme security and honest correctness, including
readable explanations, contributor records, challenges, scaling and CAT reuse.
Its [source-bound interactive model](research/assumptions-model/README.txt) is
generated from the existing evidence and clearly labelled hypothetical workflows.

No project-wide redistribution license is granted by this initial private import.
Retain upstream notices and review licensing before any public release.
