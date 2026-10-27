# Research runs and attacks

Store one directory per investigation under `research/runs/<id>/`, with a run
manifest, notes, commands, source revisions, conclusions and artifact hashes.
An hour of investigation can be one run; its duration is metadata, not a quality
or evidence score. Keep useful negative results and unanswered questions.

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
