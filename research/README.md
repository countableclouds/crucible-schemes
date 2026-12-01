# Research runs and attacks

Store one directory per investigation under `research/runs/<id>/`, with a run
manifest, notes, commands, source revisions, conclusions and artifact hashes.
The current [attack/replay contract](../docs/ATTACKS.md) describes original-input
replay, generic v2 run manifests, incomplete attempts and the read-only auditor.
An hour of investigation can be one run; its duration is metadata, not a quality
or evidence score. Keep useful negative results and unanswered questions.

For a new investigation, record its question, start/end timestamps or an explicit
unknown duration, exact construction/configurations, commands, source revisions,
environment, outcomes, evidence hashes, limitations and next questions. The notes
are the readable record; machine metadata supports reproduction. Do not infer an
hour of work from a directory name or fabricate unrecorded elapsed time.

Earlier proposals are preserved in [proposals](proposals/README.md). The first
bounded reproduction is [HQC weight-one recovery](runs/hqc-weight-one-v1/notes.md).
The stored sntrup example is source-only until reproduced with its exact native
research construction. Neither example is assigned a best-attack ranking.

An attack belongs under `schemes/<family>/attacks/<attack-id>/`. Include its code,
dependencies, mathematical description, exact game, construction/configuration,
public inputs, allowed oracle access, resource limits and reproduction command.
Private challenge secrets must not appear in attack inputs or saved public runs.

Record success, failure and timeouts. "Best" is determined within a specified
game/configuration/success target/resource profile; incomparable results coexist.
Source import, author-reported result and independent reproduction have distinct
verification statuses. Merging a contribution is not a substitute for checking it.

Large outputs belong in artifact storage with immutable hashes and retrieval
metadata. Keep small notes, scripts and result summaries in Git. Crucible notes
remain platform content and may link these artifacts. No scheduled jobs or remote
research submissions are created implicitly.
