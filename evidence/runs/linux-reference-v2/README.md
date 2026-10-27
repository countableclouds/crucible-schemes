# Complete Linux reference matrix

This archive contains all 395 current configurations, including the 16 published
reference configurations and 379 research tuples. Every configuration has its
materialized package, raw numeric receipt, derived record, five companion stack
trials per operation and two Massif v2 trials per operation. Four configurations
also retain the earlier complete Massif v1 collection.

The native plan is five workers, three warmup exchanges and twenty measured
exchanges per worker: 39,500 measured exchanges, or 118,500 operation observations.
First-call and initialization observations are separate. The five ordinary RSS
trials per operation, 5,925 companion stack attempts and 2,370 Massif v2 attempts
all completed. The original 1 MiB stack probe failures are preserved in receipts.

`matrix.json` fixes the configuration order. The three phase summaries describe
the collected schedules; the export recomputes acceptance from the individual
records instead of trusting those summaries. Receipt and trace compression is
lossless. Source and dependency build identities are retained; executables and
local build products are deliberately excluded from Git.

`platform.json` records the local Apple M5 host, the dedicated two-vCPU Linux ARM
VM, guest software, CPU affinity and the limits of host isolation. This context
was captured after collection and is a supplementary declaration, not independent
hardware attestation. Per-run environments remain in the receipts. The original
VM configuration is `vm.yaml`; its image and configuration hashes are retained.
No cloud resource was created for this matrix.

The native producer is the versioned v2 fork preserved in this repository. The
initial companion instruments were committed in `1df52d34d7cccfe0936ccb7a7c56e5f81cf1ee5d`;
records pin their exact source and profile hashes. The two infrastructure
interruptions and remediation are retained in `../../operational-failures`.

Reproduce the matrix using [the documented commands](../../../docs/REPRODUCING.md).
Different hardware or random inputs will produce different observations. An
offline audit validates record consistency and parameter binding, not independent
experimental reproduction or cryptographic security.
