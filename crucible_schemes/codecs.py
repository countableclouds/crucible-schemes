"""Lengths of first-version evaluation encodings for object-valued private keys."""


def rsa_certificate_bits(bits):
    if type(bits) is not int or not 2 <= bits <= 1536:
        raise ValueError("Unsupported RSA prime-certificate size")
    levels = [bits]
    while bits > 16:
        bits = (bits + 1) // 2 + 1
        levels.append(bits)
    return levels


def rsa_private_bytes(modulus_bits):
    if type(modulus_bits) is not int or not 32 <= modulus_bits <= 3072:
        raise ValueError("Unsupported research RSA modulus size")
    return (modulus_bits + 7) // 8 + sum(
        (bits + 7) // 8
        for first in ((modulus_bits + 1) // 2, modulus_bits // 2)
        for bits in rsa_certificate_bits(first)
    )


RSA_PRIVATE_CODEC = (
    "Evaluation codec rsa-certified-private-v1: fixed-width big-endian d at modulus width, "
    "then p-certificate values root to leaf, then q-certificate values root to leaf; "
    "each value has ceil(k/8) bytes, child k=ceil(parent_k/2)+1 until k<=16; "
    "recover each multiplier exactly as (value-1)/(2*child), reject nonintegral "
    "division, and validate both complete certificates and the private exponent"
)
