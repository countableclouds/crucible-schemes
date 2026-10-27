# Streamlined NTRU Prime

One family package; each construction release keeps its own specification,
parameter domain, stages, native backend and evidence identity.

| Release | Kind | Configurations | Native backend |
|---|---|---:|---|
| [3](constructions/3/definition.json) | research | 27 | pending-native-adapter |
| [1](constructions/1/definition.json) | published-reference | 1 | native-adapter |

A native backend means the code path exists, not that all implementations are
independently validated or production-ready. See the [audited coverage table](../../docs/COVERAGE.md)
and [reproduction commands](../../docs/REPRODUCING.md).

The default research release is `3`. Use `--release`
to select a published reference explicitly. `parameters` lists admitted tuples;
`costs` inspects one without executing scheme code.

Stored attack packages:
- [input-enumeration-v1](attacks/input-enumeration-v1/attack.json)
