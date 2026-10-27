# Automatic resource updates on Crucible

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
3. Review and merge. Relevant main-branch changes trigger **Measure and publish
   approved website resources**. Documentation-only changes do not benchmark.
4. The workflow builds pinned dependencies, measures the whole declared route
   with full memory instruments, and uploads the evidence. A separate clean job
   downloads and numerically audits it without executing adapter code, then sends
   the data to Crucible. Website charts use the resulting main publication.

A source change for a construction reruns that construction; a change to shared
measurement/build code reruns approved bindings. Bindings are processed separately,
so one failed family does not invalidate another family's completed run. Workflows
use at most three concurrent measurement runners and a 120-minute limit per
binding. Hosted-runner conditions remain visible; matching methods do not make
GitHub a controlled reference machine. Compare only matching instrument profiles.

The manual workflow can select `scheme@release`, a whole scheme, or all bindings.
Its default is a collection-only DHKEM(X25519) run. The `publish` input explicitly
requests transfer. Push-triggered runs transfer automatically once activated.

## Publication and retention

The publication ZIP contains `publication.json` and the complete portable evaluation
bundle. It pins the construction, implementation, profile mapping, source commit,
GitHub run/attempt, resource projection and every evidence file. Compiled binaries
are excluded; the original runner artifact can retain them locally. Readers can
download the ZIP from the website and rebuild `bundle/` with `report-evaluation`
using its source checkout.

The website authenticates GitHub's signed short-lived OIDC credential, restricted
to repository ID `1435154180`, owner ID `24554788`, `refs/heads/main`, and the exact
`publish-resources.yml` workflow. Its audience is the destination site's exact
`/api/resource-publications` URL. PRs, forks, other workflows, other branches and
expired credentials cannot publish. The measurement job has no OIDC publishing
permission; only the clean publication job does. There is no long-lived website
API secret in the repository. This follows GitHub's [OIDC identity model](https://docs.github.com/en/actions/reference/security/oidc).

The website checks the complete inventory, bindings, plan and measurement coverage
before committing a publication. It stores immutable projections and ZIP evidence
in PostgreSQL (SQLite in local development), not the app's ephemeral filesystem.
It never executes uploaded code or serves uploaded HTML inline. Participant access
rules also protect the downloadable evidence. The same run can retry identical
bytes; conflicting evidence from the same run is rejected. Current means the
largest authenticated run ID and then attempt for that release, never fastest.
An older run finishing late cannot roll back the displayed result.

Failed, incomplete or oversized uploads leave the last successful publication in
place. The website shows the received date, source commit and workflow link; failure
logs remain in Actions. It does not yet display pending jobs or failed-update
notifications on the website. Removing a binding stops future automatic updates;
it does not erase an earlier publication. Roll back by selecting an earlier
implementation in a new reviewed commit and measuring it again.

The initial limits are 128 MiB compressed and 192 MiB expanded per construction
publication. Packaging and upload preflight enforce both limits before requesting
credentials or transferring data. These limits allow for evidence from long stage
routes; they are not a promise that every future route fits in one publication.
Retained publications are not automatically deleted. Monitor database
and backup growth; large evidence archives can later move to content-addressed
object storage without changing the projection or binding contract. GitHub's
30-day artifact retention is supplemental, not the website's evidence store.

## One-time activation

The website integration adds migration `0026`, the data endpoint, the bounded OIDC
upload endpoint and the chart client. Deploy that application build and migrate
its database using the existing deployment procedure first. Set
`CRUCIBLE_RESOURCE_PUBLISHING=true` on that application. Read access uses the
existing private-beta membership boundary.

Set the measurement repository's Actions variable `CRUCIBLE_RESOURCE_ORIGIN` to
its canonical HTTPS origin, with no trailing slash. This is a public destination,
not a secret. The website must use the same canonical origin. An empty variable
keeps automatic push measurement/transfer disabled while allowing manual dry runs.
Do not configure an endpoint before the receiving application is ready.

Dispatch one approved binding with `publish=true`, verify its chart and evidence
download, then dispatch the remaining bindings to initialize their reports.
Subsequent relevant merges are automatic. New schemes with a new external build
dependency still need a reviewed builder; self-contained standard adapters use
the generic path. Explicit variable-length/setup protocols remain on their
separate evaluation path and are not silently coerced into this baseline.
