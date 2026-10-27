# Evaluation encodings for object-valued private keys

Private keys are storage objects, not messages counted in primitive wire cost.
Their complete serialized representations are nevertheless required to define
the runtime import boundary and caller-owned memory. These first evaluation
codecs fill previously unspecified fields; they do not change public-key,
ciphertext, transcript or mathematical configuration identities. Their text,
lengths and native code are bound into each implementation package identity.

For compressed-curve research release `curve-compressed-v2`, encode the immutable
curve code (one byte, 1 through 50), followed by the scalar as fixed-width
big-endian bytes of length `ceil(bit_length(q-1)/8)`. The code comes from the
construction's frozen transcript profile, not the mutable display route. Import
rejects a mismatched code, wrong length, zero, or a scalar at least `q`.
This retains the reference private object's context check.

For RSA research release `4`, `rsa-certified-private-v1` encodes `d` at modulus
width, then the values in the `p` certificate from root to leaf, then the values
in the `q` certificate. Every integer is unsigned, fixed-width, big-endian.
The two root bit lengths are `ceil(modulus_bits/2)` and `floor(modulus_bits/2)`.
A nonleaf at `k` bits has a child at `ceil(k/2)+1` bits; a value at no more than
16 bits is a leaf. Each value occupies `ceil(k/8)` bytes. Thus the whole length
is fixed by the configuration, including its complete primality proofs.

The certificate multiplier is redundant: recover it by exact division
`R=(value-1)/(2*child)`. Reject a nonzero remainder or nonpositive result.
Decapsulation checks every bit length, exact trial primality at leaves, all
Pocklington conditions, distinct factors, the full modulus length, and
`0<d<phi` and `65537*d mod phi=1`. Import and these checks are inside every timed
decapsulation. No certificate or per-key big integer is cached between calls.

RSA key generation preserves the archived structured prime sampler, its shared
131,072-candidate budget, 64-pair budget and five-second monotonic deadline.
A budget abort creates no key and is recorded as an operation error, distinct
from an honest agreement failure. Instrumentation can cause an abort that would
not occur in a native run. Never disable that deadline while claiming to measure
the same construction, and never present a failed instrumented attempt as a
successful memory observation.

Neither these codecs nor passing differential checks constitute a side-channel
audit or a security claim. The custom research RSA and EC constructions remain
distinct from standardized RSA-KEM and RFC9180 DHKEM.
