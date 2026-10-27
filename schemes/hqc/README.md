# HQC

One family package; each construction release keeps its own specification,
parameter domain, stages, native backend and evidence identity.

| Release | Kind | Configurations | Native backend |
|---|---|---:|---|
| [modeled-research-v3](constructions/modeled-research-v3/definition.json) | research | 66 | native-adapter |
| [20250822-oqs016-v1](constructions/20250822-oqs016-v1/definition.json) | published-reference | 3 | native-adapter |

A native backend means the code path exists, not that all implementations are
independently validated or production-ready. See the [audited coverage table](../../docs/COVERAGE.md)
and [reproduction commands](../../docs/REPRODUCING.md).

The default research release is `modeled-research-v3`. Use `--release`
to select a published reference explicitly. `parameters` lists admitted tuples;
`costs` inspects one without executing scheme code.

Stored attack packages:
- [weight-one-recovery-v1](attacks/weight-one-recovery-v1/attack.json)
