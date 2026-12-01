# Sharing attacks for later reproduction

The participant workflow is deliberately lightweight: share the attack code,
how to run it, the original challenge inputs, and an honest account of compute
used and limitations. These are contributor declarations. Independent replay
is optional; automatic execution or a reproduction certificate is not required
to share a successful attack. The website checks the submitted answer separately.

The structured recipes and native investigation records below are optional
tools for making that material useful to future researchers, not extra hurdles
for ordinary participants. Benchmarking the platform's scheme implementations
on its reference machine is a separate, more controlled measurement process.

A successful shared-key check, an execution reproduced by another researcher,
and a resource measurement are three different pieces of evidence. Keep them
separate. This repository's auditors check consistency of retained artifacts;
they do not run a solver, check an undisclosed secret, or certify a compute claim.

## Reproduce an existing website result

Use the website's current standalone client after the original round closes:

```sh
python3 crucible_cli.py reproduce SUBMISSION_UUID --path replay
```

This retrieves the original public challenge, its frozen protocol manifest,
reported method/compute and hash-checked source. It does not request a fresh
instance, execute code or install dependencies. Access still requires an
authorized participant. Never put login tokens or local client state in Git.

The optional `source/attack/reproduce.json` identifies the intended runtime,
entrypoint, argv and dependency lockfiles. All of its referenced files must be
inside the same frozen source snapshot. Its argument vector uses one standalone
`{challenge}` placeholder, replaced with the absolute original challenge path;
other relative paths are resolved from `source/`. Inspect the code and declared
dependencies before explicitly running it. A recipe is a contributor's
declaration, not proof that it describes the original run faithfully.

Save only the recovered hexadecimal key (or JSON containing `candidate`) to a
private file. Then use `verify-reproduction --path replay candidate.txt`. The
receipt reports whether the key matches the original verifier and awards no
points. It is not a signature or proof of independent execution. Do not commit
the candidate, tokens or `.crucible-reproduction.json`. Record the exact source,
input digest, actual command, environment, observations and limitations in a
research note. A missing source or recipe must remain an explicit limitation.

## Archive a native investigation

Keep `attack.json` as a `crucible-attack-package-v1` object scoped to one exact
scheme, release, configuration and game. Its `files` inventory covers all attack
sources and dependency descriptions with relative paths and SHA-256 hashes.
The existing HQC and sntrup packages illustrate the outer layout.

New native runs use `crucible-attack-run-v2`. In addition to the four scope fields
(`scheme`, `release`, `configuration`, `game`), record:

| Field | Meaning |
| --- | --- |
| `planned_attempts` | Positive integer, at most 10,000. Include failures, timeouts and interruptions. |
| `attack_files` | The complete path/hash inventory from the scoped attack package. |
| `producer_files` | Path/hash inventory of the retained checker and generator sources, with any filenames. |
| `package` | Relative directory containing the frozen native package and specification. |
| `runner_profile` | Exact supported runner contract, e.g. `serialized-native-honest-v1`. |
| `environment` | Actual machine/runtime/worker information; say what is unknown. |
| `timing_scope` | Exactly what a reported time includes and excludes. |
| `limitations` | Missing evidence, scope restrictions and any dependence between trials. |
| `attempts` | Ordered records with integer `trial` values `0..planned_attempts-1`. |

Each attempt has a `status`: `recovered`, `failed`, `timeout`,
`generation-error`, or `not-run` (with a nonempty reason). Once an input exists,
save its exact `public_artifact` path and `public_sha256`; never substitute a
newly generated input. `wall_ns`, if measured, is a nonnegative integer; omit
it if unknown. Public artifacts use the existing native transcript fields:
`scheme_id`, `version`, `profile_id`, `configuration`, `parameters`,
`public_key`, `ciphertext`. They contain no private key or target secret.
`profile_id` is the exact configuration alias, or its configuration hash when
there is no alias; an unlisted configuration need not acquire a display stage.

Store `archive.json` with a `files` array covering the run JSON, original public
inputs, every package file and all retained producer files. It hashes the files,
not itself. The run's `attack_files` separately binds the attack package. Avoid
circular identities: the attack package may list run paths but a run pins the
attack's source inventory, not the whole outer `attack.json`.

Check a new run before registering its catalogue link:

```sh
python3 scripts/audit_research.py \
  --run research/runs/INVESTIGATION/run.json \
  --attack schemes/FAMILY/attacks/ATTACK/attack.json
```

Then add its repository-relative run path to the attack's `runs` array. The
normal `python3 scripts/audit_research.py` checks all registered investigations.
Changing a source file requires a new result record; it must not rewrite an
old one. Record all planned attempts even if the investigation was interrupted.
The format does not imply independent randomness, a population success rate or
a best-attack ranking. Repeating one saved input does not create independent
evidence. The website replay export and native-run envelope are different
formats; do not rename one to make it pass the other's checks.

## Historical and candidate boundaries

The existing three-trial HQC run retains its v1 bytes and specific validation.
New v2 runs can use any admitted family and a declared attempt count. Unknown
versions fail rather than silently inheriting today's interpretation.

The RSA v5 website candidate is frozen under `research/proposals/rsa-kem-v5/`.
Its standalone arithmetic checker can replay the retained public test inputs.
It is not yet a native catalogue implementation. RSA v4 stays the current
companion construction; its timings, KDF and certified-key codec are never
relabelled as v5. The candidate README records what remains for admission.
