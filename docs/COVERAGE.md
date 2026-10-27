# Coverage of the current packages

Automatically derived from audited records. Counts refer to exact parameter configurations.

| Scheme | Construction | Configurations | Native pilots | Heap + stack profile |
|---|---|---:|---:|---:|
| teaching-dh-kem | 7 | 50 | 50 | 0 |
| rsa-kem | 4 | 50 | 0 | 0 |
| dhkem-x25519 | curve-compressed-v2 | 50 | 0 | 0 |
| dhkem-x25519 | 1 | 1 | 1 | 0 |
| ml-kem | compressed-research-v4 | 6 | 0 | 0 |
| ml-kem | fips203-oqs016-v1 | 3 | 3 | 1 |
| frodokem | anchor-research-v3 | 80 | 80 | 0 |
| frodokem | salted-oqs016-v1 | 3 | 3 | 1 |
| sntrup | 3 | 27 | 0 | 0 |
| sntrup | 1 | 1 | 1 | 1 |
| hqc | modeled-research-v3 | 66 | 66 | 0 |
| hqc | 20250822-oqs016-v1 | 3 | 3 | 1 |
| classic-mceliece | length-research-v1 | 50 | 50 | 0 |
| classic-mceliece | 20221023-oqs016-v1 | 5 | 5 | 1 |

Communication is declared for all configurations. Native measurements cross-check actual serialized lengths for the measured implementations. RSA and the compressed-curve research family still need specified private-key serializations.

Native pilots: two workers, one warmup and three measured sequences per worker, plus separate memory attempts. These establish pipeline coverage; they are not controlled performance rankings.

Heap + stack results use the separately identified Linux Massif profile. Static storage, mappings, allocator effects and snapshot limits prevent labeling this an exact total-RAM requirement. Whole-process RSS and stack-watermark observations remain available in native receipts.

Correctness claims and their assumptions are preserved. No numerical security estimate or negligible correctness-failure bound is inferred from these runs.
