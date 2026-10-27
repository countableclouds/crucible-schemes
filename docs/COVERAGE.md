# Coverage of the current packages

Automatically derived from audited records. Counts refer to exact parameter configurations with at least one qualifying implementation record; they do not assert coverage for every registered implementation. Select an implementation and profile in the dashboard to see its actual coverage.

| Scheme | Construction | Configurations | Native observed | Standard v2 plan | Process RSS | 8 MiB stack probe | Complete heap + stack |
|---|---|---:|---:|---:|---:|---:|---:|
| teaching-dh-kem | 7 | 50 | 50 | 50 | 50 | 50 | 50 |
| rsa-kem | 4 | 50 | 50 | 50 | 50 | 50 | 50 |
| dhkem-x25519 | curve-compressed-v2 | 50 | 50 | 50 | 50 | 50 | 50 |
| dhkem-x25519 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| ml-kem | compressed-research-v4 | 6 | 6 | 6 | 6 | 6 | 6 |
| ml-kem | fips203-oqs016-v1 | 3 | 3 | 3 | 3 | 3 | 3 |
| frodokem | anchor-research-v3 | 80 | 80 | 80 | 80 | 80 | 80 |
| frodokem | salted-oqs016-v1 | 3 | 3 | 3 | 3 | 3 | 3 |
| sntrup | 3 | 27 | 27 | 27 | 27 | 27 | 27 |
| sntrup | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| hqc | modeled-research-v3 | 66 | 66 | 66 | 66 | 66 | 66 |
| hqc | 20250822-oqs016-v1 | 3 | 3 | 3 | 3 | 3 | 3 |
| classic-mceliece | length-research-v1 | 50 | 50 | 50 | 50 | 50 | 50 |
| classic-mceliece | 20221023-oqs016-v1 | 5 | 5 | 5 | 5 | 5 | 5 |

Communication is declared for all configurations. Native measurements cross-check actual serialized lengths for the measured implementations. Complete private-key encodings are also specified, including research RSA certificates and EC context tags; private keys are storage, not transmitted messages.

Native pilots: two workers, one warmup and three measured sequences per worker, plus separate memory attempts. These establish pipeline coverage; they are not controlled performance rankings.

The standard v2 plan uses five workers, three warmups, twenty measured sequences per worker (100 per operation), and five separate native memory trials. Platform conditions remain part of each comparison. Failed or incomplete instrumented attempts are retained and do not count as complete heap + stack coverage.

Heap + stack results use the separately identified Linux Massif profile. Static storage, mappings, allocator effects and snapshot limits prevent labeling this an exact total-RAM requirement. Whole-process RSS and stack-watermark observations remain available in native receipts.

Correctness claims and their assumptions are preserved. No numerical security estimate or negligible correctness-failure bound is inferred from these runs.
