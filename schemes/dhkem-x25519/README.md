# Elliptic-curve DH

One family package; each construction release keeps its own specification,
parameter domain, stages, native backend and evidence identity.

| Release | Kind | Configurations | Native backend |
|---|---|---:|---|
| [curve-compressed-v2](constructions/curve-compressed-v2/definition.json) | research | 50 | pending-native-adapter |
| [1](constructions/1/definition.json) | published-reference | 1 | native-adapter |

The directory identifier is historical: `curve-compressed-v2` uses custom
Weierstrass curves and its own transform. Only release `1` is RFC9180
DHKEM(X25519, HKDF-SHA256). Their encodings and timings are distinct.

A native backend means the code path exists, not that all implementations are
independently validated or production-ready. See the [audited coverage table](../../docs/COVERAGE.md)
and [reproduction commands](../../docs/REPRODUCING.md).

The default research release is `curve-compressed-v2`. Use `--release`
to select a published reference explicitly. `parameters` lists admitted tuples;
`costs` inspects one without executing scheme code.
