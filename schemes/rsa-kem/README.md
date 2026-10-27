# RSA KEM

One family package; each construction release keeps its own specification,
parameter domain, stages, native backend and evidence identity.

| Release | Kind | Configurations | Native backend |
|---|---|---:|---|
| [4](constructions/4/definition.json) | research | 50 | pending-native-adapter |

A native backend means the code path exists, not that all implementations are
independently validated or production-ready. See the [audited coverage table](../../docs/COVERAGE.md)
and [reproduction commands](../../docs/REPRODUCING.md).

The default research release is `4`. Use `--release`
to select a published reference explicitly. `parameters` lists admitted tuples;
`costs` inspects one without executing scheme code.
