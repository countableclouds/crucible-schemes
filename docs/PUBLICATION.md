# Deliberate resource measurements for Crucible

A reviewed entry in `publication/registry.json` connects one construction release
to its existing website scheme and profiles. It chooses exactly one main
implementation revision and maps every parameter configuration to a website
profile. The protocol identity covers parameters, distributions, algorithms,
encodings and KDF; an implementation improvement cannot quietly rename a different
protocol as the old one. The first registry connects all 14 existing construction
releases, covering 395 configurations.

“Approved” here means approved for resource publication by review/merge into the
trusted repository's `main` branch. It does not certify security, negligible
failure probability, side-channel resistance or NIST acceptance. The website's
existing admission, security and correctness processes remain authoritative.

## Author workflow

1. Add the standard implementation and register its immutable revision using the
   authoring guide. Source changes require a new revision and fresh source hashes.
2. Change the binding's `implementation` to the revision chosen as main. A new
   construction also needs an admitted website release and exact profile mapping.
3. Review and merge, then deliberately run **Measure and publish approved website
   resources** from `main`. Choose one approved release, a scheme, or enter `all` in the
   binding input for all releases. Its clean planner announces the complete
   desired catalogue, then queues the selected measurements. Pushes and schedules
   do not run this workflow.
4. The workflow builds pinned dependencies, measures the whole declared route
   with full memory instruments, and uploads the evidence. A separate clean job
   downloads and numerically audits it without executing adapter code, then sends
   the data to Crucible. Website charts use the resulting main publication.

Common OpenSSL/liboqs preparation is shared only within that exact run/attempt;
it has no publishing permission. [The handoff contract](SHARED-DEPENDENCIES.md)
checks the trusted job-output digest, complete restored inventory, exact source
and compiler/system compatibility. Every consumer performs its own liboqs KATs
and exact configuration-specific builds. A preparation failure produces failed
measurement jobs without starting measurements; the finalizer can retain their
terminal failure and cannot turn missing observations into a complete report.

After changing a construction, deliberately select its release for a new run.
After changing shared measurement/build code, select all bindings. Until a new
run announces the desired inputs, the site has no evidence of that change; its
current report describes the last announced binding. It is not a live comparison
to every Git commit. Bindings are processed separately,
so one failed family does not invalidate another family's completed run. Workflows
use at most three concurrent measurement runners and a 120-minute limit per
binding. Hosted-runner conditions remain visible; matching methods do not make
GitHub a controlled reference machine. Compare only matching instrument profiles.

Measurement policy profiles under `profiles/` participate in both scheduling and
the desired-input fingerprint. Source commit identity is separate from the
construction, implementation and measurement inputs that define compatibility.
The planner checks current main before announcing desired resources; an old
workflow rerun cannot announce a stale catalogue.

The manual workflow can select `scheme@release`, a whole scheme, or the exact
reserved selector `all` for all approved bindings. Do not leave the input blank
to request everything: GitHub can substitute the safe default for a blank input.
Before treating a run as a full catalogue run, check the planner matrix contains
all 14 approved release bindings (currently 395 configurations).
Its default is a collection-only DHKEM(X25519) run. The `publish` input explicitly
requests transfer for that run. Configuring a destination and enabling the receiver
permit authenticated transfer; neither starts or schedules measurement jobs.

## Publication and retention

The versioned publication ZIP is the authoritative machine report. A completed
report contains `publication.json` and the complete portable evaluation bundle,
including compact `resources.json`. It pins the construction, implementation,
profile mapping, desired activation, measurement-input fingerprint, source commit,
GitHub run/attempt, resource projection and every evidence file. Compiled binaries
are excluded. Generated reports are not committed back into Git, so publishing
does not recursively trigger another benchmark. Readers can
download the ZIP from the website and rebuild `bundle/` with `report-evaluation`
using its source checkout.

The website authenticates GitHub's signed short-lived OIDC credential, restricted
to repository ID `1435154180`, owner ID `24554788`, `refs/heads/main`, and the exact
`publish-resources.yml` workflow. Its audience is the destination site's exact
`/api/resource-publications` URL. PRs, forks, other workflows, other branches and
expired credentials cannot publish. The measurement job has no OIDC publishing
permission; only the clean planner and publication jobs do. There is no long-lived website
API secret in the repository. This follows GitHub's [OIDC identity model](https://docs.github.com/en/actions/reference/security/oidc).

The website checks the complete inventory, bindings, plan and measurement coverage
before committing a publication. It stores immutable projections and ZIP evidence
in PostgreSQL (SQLite in local development), not the app's ephemeral filesystem.
It never executes uploaded code or serves uploaded HTML inline. Participant access
rules also protect the downloadable evidence. The same run can retry identical
bytes; conflicting evidence from the same run/attempt/release is rejected. Current
requires the active desired binding, exact activation and matching measurement
inputs. Among compatible completed reports, authenticated run/attempt orders the
evidence; it never selects the fastest observation. An older run finishing late
cannot roll back a newer binding or reactivate a removed binding.

Unchanged desired bindings retain their activation. Changes, removal/readdition
and rollback create a new activation and require a new measurement. Historical
reports remain retained; they are not relabeled as a newly executed report.

Queued events are explicit; the site does not infer that a job is running. The
clean publisher checks the exact measurement job through GitHub's
[run-attempt jobs API](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt).
Incomplete, failed, cancelled and timed-out executions produce a durable terminal
report with `failure.json` and available partial evidence. Numeric fragments are
inert historical evidence and cannot populate a complete graph. If no artifact
was uploaded, the report says `unavailable`. Over-capacity partial evidence says
`omitted_capacity`; no observations are invented. If cancellation prevents the
clean finalizer from executing, no terminal state is fabricated: queued remains
the last known event until a later execution supplies evidence.

Missing current measurements display **Resources not calculated**; results for an
older binding remain explicitly historical. A failed refresh of the same binding
does not erase its prior compatible completed report. Machine/instrument profiles
remain distinct and cannot be combined into a single comparable curve.

Artifact names include the attempt number. For a new attempt, rerun **all jobs**
or dispatch a fresh workflow: rerunning only the publisher cannot relabel an old
attempt's measurements. An interrupted transfer can retry the same immutable
archive while its matching workflow identity is available.

The initial limits are 128 MiB compressed and 192 MiB expanded per construction
publication. Packaging and upload preflight enforce both limits before requesting
credentials or transferring data. These limits allow for evidence from long stage
routes; they are not a promise that every future route fits in one publication.
Retained publications are not automatically deleted. Monitor database
and backup growth; large evidence archives can later move to content-addressed
object storage without changing the projection or binding contract. GitHub's
30-day artifact retention is supplemental, not the website's evidence store.

## One-time activation

The website integration adds migration `0026` for reports and `0027` for desired
bindings/lifecycle evidence, the data endpoint, the bounded OIDC
upload endpoint and the chart client. Deploy that application build and migrate
its database using the existing deployment procedure first. Set
`CRUCIBLE_RESOURCE_PUBLISHING=true` on that application. Read access uses the
existing private-beta membership boundary.

Set the measurement repository's Actions variable `CRUCIBLE_RESOURCE_ORIGIN` to
its canonical HTTPS origin, with no trailing slash. This is a public destination,
not a secret. The website must use the same canonical origin. An empty variable
allows collection-only runs but cannot publish. With the variable configured,
publication still requires an explicit main-branch dispatch with `publish=true`.
Do not configure an endpoint before the receiving application is ready.

Dispatch one approved binding with `publish=true`, verify its desired activation,
chart and evidence
download, then dispatch the remaining bindings to initialize their reports.
Later measurements require another explicit dispatch. New schemes with a new external build
dependency still need a reviewed builder; self-contained standard adapters use
the generic path. Explicit variable-length/setup protocols remain on their
separate evaluation path and are not silently coerced into this baseline.
