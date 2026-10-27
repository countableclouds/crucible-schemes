# Retained infrastructure interruptions

These diagnostics belong to the full local Linux reference matrix. They are
preserved separately from accepted numeric resource records.

- The first Massif v1 collection stopped when an allocation-attribution trace
  exceeded the 32 MB inspection limit. Four configurations had already completed
  and remain archived under the original profile. The three diagnostic traces
  here include the over-limit trace. No numeric record was accepted for that
  incomplete configuration. Inventory sizes and SHA-256 values refer to the
  decompressed trace bytes.
- A companion stack build failed at link time because the initial RAM-backed
  temporary workspace was full. No measurement had started for that configuration.
  Its partial object inventory is recorded, but compiled objects are retained
  only in the local VM, outside Git. The original log retains the linker failure.

All ordinary native timing had already finished. The workspace moved to VM disk,
with old paths preserved by a symlink. Stack collection resumed without replacing
completed attempts. A separately identified Massif v2 profile limits attribution
detail and output size; all configurations were measured under that new profile.
The completed v2 data and all 8 MiB stack observations are in
`../runs/linux-reference-v2`. No slow or unsuccessful native timing observation
was removed or replaced as part of this remediation.

The collection logs and `record.json` document the interruptions and remediation.
Logs and hashes establish provenance and consistency; they are not independent
attestation that the runs occurred.
