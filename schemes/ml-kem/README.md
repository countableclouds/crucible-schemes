# ML-KEM and module-LWE research

One family package; each construction release keeps its own specification,
parameter domain, stages, native backend and evidence identity.

| Release | Kind | Configurations | Native backend |
|---|---|---:|---|
| [compressed-research-v4](constructions/compressed-research-v4/definition.json) | research | 6 | pending-native-adapter |
| [fips203-oqs016-v1](constructions/fips203-oqs016-v1/definition.json) | published-reference | 3 | native-adapter |

A native backend means the code path exists, not that all implementations are
independently validated or production-ready. See the [audited coverage table](../../docs/COVERAGE.md)
and [reproduction commands](../../docs/REPRODUCING.md).

The default research release is `compressed-research-v4`. Use `--release`
to select a published reference explicitly. `parameters` lists admitted tuples;
`costs` inspects one without executing scheme code.
