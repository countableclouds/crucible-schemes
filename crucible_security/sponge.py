"""Fixed-schedule SHA3 circuits, using the already instrumented Keccak recipe."""
from . import circuits, keccak


def sha3(g, message, bits=256):
    if bits not in (256, 512):
        raise ValueError('Only SHA3-256 and SHA3-512 are bound here')
    rate = 200 - bits // 4
    padded = bytearray(message) + bytearray(rate - len(message) % rate)
    padded[len(message)] ^= 0x06
    padded[-1] ^= 0x80
    state = [[0] * 64 for _ in range(25)]
    for offset in range(0, len(padded), rate):
        for lane in range(rate // 8):
            word = int.from_bytes(padded[offset+8*lane:offset+8*lane+8], 'little')
            state[lane] = [g.xor(a, b) for a, b in zip(state[lane], circuits.bits(word, 64))]
        state = keccak.permute(g, state)
    return b''.join(circuits.integer(lane).to_bytes(8, 'little') for lane in state)[:bits//8]


def sha3_gates(message_bytes, bits=256):
    if type(message_bytes) is not int or message_bytes < 0 or bits not in (256, 512):
        raise ValueError('Invalid SHA3 circuit shape')
    rate = 200 - bits // 4
    return (message_bytes // rate + 1) * (rate * 8 + keccak.PERMUTATION_GATES)
