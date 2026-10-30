"""Straightforward bit-circuit SHAKE256, including every absorption/permutation."""
from . import circuits as c

ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
ROTATIONS = ((0,36,3,41,18),(1,44,10,45,2),(62,6,43,15,61),
             (28,55,25,21,56),(27,20,39,8,14))
PERMUTATION_GATES = 24 * 8064


def _xor(g, a, b):
    return [g.xor(x,y) for x,y in zip(a,b)]


def _rotate(a, amount):
    return [a[(i-amount) % 64] for i in range(64)]


def permute(g, state):
    for constant in ROUND_CONSTANTS:
        parity = []
        for x in range(5):
            column = state[x]
            for y in range(1,5):
                column = _xor(g, column, state[x+5*y])
            parity.append(column)
        corrections = [_xor(g, parity[(x-1)%5], _rotate(parity[(x+1)%5],1)) for x in range(5)]
        moved = [None] * 25
        for x in range(5):
            for y in range(5):
                lane = _xor(g, state[x+5*y], corrections[x])
                moved[y+5*((2*x+3*y)%5)] = _rotate(lane, ROTATIONS[x][y])
        state = [[g.xor(u,g.and_(g.not_(v),w)) for u,v,w in
                  zip(moved[x+5*y],moved[(x+1)%5+5*y],moved[(x+2)%5+5*y])]
                 for y in range(5) for x in range(5)]
        state[0] = _xor(g, state[0], c.bits(constant,64))
    return state


def shake256(g, message, output_bytes=32):
    if type(output_bytes) is not int or output_bytes < 1:
        raise ValueError('Positive output length required')
    padded = bytearray(message) + bytearray(136-len(message)%136)
    padded[len(message)] ^= 0x1f
    padded[-1] ^= 0x80
    state = [[0]*64 for _ in range(25)]
    for offset in range(0,len(padded),136):
        for lane in range(17):
            word = int.from_bytes(padded[offset+8*lane:offset+8*lane+8],'little')
            state[lane] = _xor(g, state[lane], c.bits(word,64))
        state = permute(g, state)
    out = bytearray()
    while True:
        out.extend(b''.join(c.integer(x).to_bytes(8,'little') for x in state[:17]))
        if len(out) >= output_bytes:
            return bytes(out[:output_bytes])
        state = permute(g, state)


def shake256_gates(message_bytes, output_bytes=32):
    if type(message_bytes) is not int or message_bytes < 0 or type(output_bytes) is not int or output_bytes < 1:
        raise ValueError('Nonnegative message and positive output lengths required')
    blocks = message_bytes//136+1
    return blocks*(1088+PERMUTATION_GATES) + ((output_bytes-1)//136)*PERMUTATION_GATES
