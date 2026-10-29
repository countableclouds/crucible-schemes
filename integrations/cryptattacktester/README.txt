PINNED CRYPTATTACKTESTER BACKEND

Upstream: https://cat.cr.yp.to/software.html
Archive: https://cat.cr.yp.to/cryptattacktester-20231020.tar.gz
SHA-256: 691e21b9829bd49e715016b4a4e7988a56d4c5ebd46eb252029f5b9e754df812

Only Crucible-owned adapter code is stored here. No explicit redistribution
license was found in the archive. Do not automatically vendor upstream source
or publish an image containing it. Keep the archive separately for reproduction.

Debian build dependencies used: g++, make, libgmp-dev, libmpfi-dev, libmpfr-dev,
libssl-dev. Exact versions and output binary hashes are in each run's build
receipt. Python 3.12+ is required. Run on a disposable worker, not in the website
request handler. The adapter is research tooling, not a hostile-code sandbox.

Obtain the archive from the URL above, then build from an unused output directory:

  python3 integrations/cryptattacktester/build.py \
    --archive /path/to/cryptattacktester-20231020.tar.gz \
    --output /path/to/new-cat-build

The builder verifies the archive hash before extraction, rejects nonregular
entries and path escapes, bounds expansion, and builds only the required tools.
It does not modify the CAT algorithms. bridge.cpp accepts explicit N,K,W and
attack parameters, checking CAT's attack validity predicate. It intentionally
bypasses the upstream exploratory problem enumerator's rate restriction.

Run the committed bounded plan; the output is a new run receipt:

  python3 integrations/cryptattacktester/run.py \
    --plan research/runs/cat-v1/plan.json \
    --build /path/to/new-cat-build --output /path/to/new-results.json

Repeat with research/runs/cat-calibration-v1/plan.json for the stronger calibration.
Each subprocess is capped at 90 seconds. Toy simulation also caps N, gate count
and trial count; production-sized instances only run mathematical predictors.
Never run the upstream full search/simulation scripts as part of ordinary CI.

The main plan uses a fixed ISD0 baseline at each configuration and selected ISD1/
ISD2 parameters from bundled precomputed search files at the five published
parameter sets. These files supply parameters only: all saved numeric results
are freshly computed. The plan includes the original line hash and selection
objective. It is not a global search or a claim to cover the latest attacks.

For full plan regeneration from the verified extracted source, call
crucible_security.cat.plan(Path('/path/to/extracted/cryptattacktester-20231020'))
in a source checkout and serialize with json.dumps(...,indent=2,sort_keys=True)
plus a trailing newline. The committed plan can be reused without regeneration.

run.py's raw requested_recovery_probability is a scheduling hint referring to
the native prob column BEFORE the collision correction, not prob2 and not a
theorem. The normalized record names it requested_native_probability and preserves
that distinction. Every requested point is recomputed by CAT; the scheduling
formula does not supply an independent amplification proof.

To revalidate the saved evidence without CAT, and build the portable preview:

  python3 -m crucible_security cat-compatibility
  python3 -m crucible_security build-evidence --output .local/evidence-preview
  python3 -m unittest discover -s tests -p 'test_security_cat.py' -v

Byte hashes of rebuilt native binaries can change with build path/toolchain.
Record each environment honestly; compare predicted integers and enclosing
intervals, and exact toy results under the pinned seeds. Keep elapsed time as
run metadata, not a scientific gate-cost measurement.

The JSON importer is for this trusted, pinned backend and known local plans.
Scientific review is not implemented by a hash check. Production admission,
review authority, arbitrary-provider schemas and execution isolation are described
in docs/EVIDENCE-ARCHITECTURE.txt and still require website work.
