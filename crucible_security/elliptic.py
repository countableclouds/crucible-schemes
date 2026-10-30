"""Complete affine EC circuits, with finite counts (no generic-group oracle)."""
from . import circuits as c


def sub_mod(g, a, b, p):
    difference, borrow = c.subtract(g, a, b)
    corrected, _ = c.add(g, difference, p)
    return c.mux(g, borrow, difference, corrected)


def point(value, width):
    if value is None:
        return [0] * (2 * width) + [1]
    return c.bits(value[0], width) + c.bits(value[1], width) + [0]


def affine(value):
    width = (len(value) - 1) // 2
    return None if value[-1] else (c.integer(value[:width]), c.integer(value[width:-1]))


def add(g, left, right, modulus, coefficient):
    """All pairs of valid points, including infinity, doubling and verticals."""
    w = (len(left) - 1) // 2
    p, a = c.bits(modulus, w), c.bits(coefficient, w)
    x1, y1, x2, y2 = left[:w], left[w:-1], right[:w], right[w:-1]
    same_x, same_y = c.equal(g, x1, x2), c.equal(g, y1, y2)
    square = c.mul_mod(g, x1, x1, p)
    triple = c.add_mod(g, c.add_mod(g, square, square, p), square, p)
    double_num = c.add_mod(g, triple, a, p)
    double_den = c.add_mod(g, y1, y1, p)
    numerator = c.mux(g, same_x, sub_mod(g, y2, y1, p), double_num)
    denominator = c.mux(g, same_x, sub_mod(g, x2, x1, p), double_den)
    inverse = c.power_mod(g, denominator, modulus - 2, p)
    slope = c.mul_mod(g, numerator, inverse, p)
    x3 = sub_mod(g, sub_mod(g, c.mul_mod(g, slope, slope, p), x1, p), x2, p)
    y3 = sub_mod(g, c.mul_mod(g, slope, sub_mod(g, x1, x3, p), p), y1, p)
    vertical = g.and_(same_x, g.not_(same_y))
    zero_den = c.equal(g, denominator, [0] * w)
    infinity = g.xor(g.xor(vertical, zero_den), g.and_(vertical, zero_den))
    result = c.mux(g, infinity, x3 + y3, [0] * (2 * w)) + [infinity]
    result = c.mux(g, left[-1], result, right)
    return c.mux(g, right[-1], result, left)


def add_gates(modulus, width):
    exponent = modulus - 2
    return ((exponent.bit_length() + exponent.bit_count() + 4) * c.mul_mod_gates(width)
            + 4 * (14 * width + 15) + 6 * (14 * width + 1) + 33 * width + 8)


def fixed_multiply(g, base, scalar, p, a):
    out = point(None, (len(base) - 1) // 2)
    for bit in bin(scalar)[2:]:
        out = add(g, out, out, p, a)
        if bit == '1':  # fixed public schedule
            out = add(g, out, base, p, a)
    return out


def variable_multiply(g, base, scalar_bits, p, a):
    out = point(None, (len(base) - 1) // 2)
    for bit in reversed(scalar_bits):
        doubled = add(g, out, out, p, a)
        out = c.mux(g, bit, doubled, add(g, doubled, base, p, a))
    return out


def decompress(g, encoded, p, a, b):
    """Honest nonidentity compressed points for the pinned p=3 mod 4 curves."""
    if p % 4 != 3 or encoded[0] not in (2, 3):
        raise ValueError('This recipe requires the pinned compressed-point profile')
    w = 8 * (len(encoded) - 1)
    pp, x = c.bits(p, w), c.bits(int.from_bytes(encoded[1:], 'big'), w)
    cube = c.mul_mod(g, c.mul_mod(g, x, x, pp), x, pp)
    ax = c.mul_mod(g, c.bits(a, w), x, pp)
    rhs = c.add_mod(g, c.add_mod(g, cube, ax, pp), c.bits(b, w), pp)
    y = c.power_mod(g, rhs, (p + 1) // 4, pp)
    negative = sub_mod(g, [0] * w, y, pp)
    y = c.mux(g, g.xor(y[0], encoded[0] & 1), y, negative)
    return x + y + [0]


def decompress_gates(p, w):
    exponent = (p + 1) // 4
    return ((3 + exponent.bit_length() + exponent.bit_count()) * c.mul_mod_gates(w)
            + 2 * (14 * w + 15) + 14 * w + 1 + 3 * w + 1)


def bsgs_shared(g, p, a, generator, public, ciphertext, order):
    """All x in [1,q-1]; sorted full points; returns x*C as circuit wires."""
    w = (len(public) - 1) // 2
    m, giants, size, b = c.bsgs_shape(order - 1)
    length = 2 * w + 1
    base = point(generator, w)
    step = fixed_multiply(g, base, m, p, a)
    step = step[:w] + sub_mod(g, [0] * w, step[w:-1], c.bits(p, w)) + step[-1:]
    rows, running = [], base
    for i in range(m):
        rows.append(running + [0, 0] + c.bits(i, b))
        if i + 1 < m:
            running = add(g, running, base, p, a)
    running = public
    for j in range(giants):
        rows.append(running + [0, 1] + c.bits(j, b))
        if j + 1 < giants:
            running = add(g, running, step, p, a)
    rows.extend([[0] * length + [1, 0] + [0] * b for _ in range(size - len(rows))])
    rows = c.bitonic_sort(g, rows, length + 1)
    chosen_i = chosen_j = [0] * b
    for left, right in zip(rows, rows[1:]):
        match = g.and_(c.equal(g, left[:length+1], right[:length+1]),
                       g.xor(left[length+1], right[length+1]))
        i = c.mux(g, left[length+1], left[length+2:], right[length+2:])
        j = c.mux(g, left[length+1], right[length+2:], left[length+2:])
        chosen_i = c.mux(g, match, chosen_i, i)
        chosen_j = c.mux(g, match, chosen_j, j)
    d = 2 * b + 1
    product = [0] * d
    for shift in range(b):
        term = ([0]*shift + chosen_j + [0]*d)[:d] if (m >> shift) & 1 else [0]*d
        product, _ = c.add(g, product, term)
    exponent, _ = c.add(g, product, chosen_i + [0] * (d-b), 1)
    return variable_multiply(g, ciphertext, exponent, p, a)


def bsgs_cost(p, order, w):
    m, giants, size, b = c.bsgs_shape(order - 1)
    length, d, level = 2*w+1, 2*b+1, size.bit_length()-1
    addition = add_gates(p, w)
    return {
        'preprocessing': (m.bit_length()+m.bit_count()+m-1)*addition + 14*w+1,
        'giant_steps': (giants-1)*addition,
        'sorting': size*level*(level+1)//4 * (6*(length+1)+1+6*(length+2+b)),
        'scan': (size-1)*(3*(length+1)-1+2+12*b),
        'assemble_scalar': 5*d*(b+1),
        'shared_point': d*(2*addition+6*w+3),
    }


def encode(value):
    w = (len(value)-1)//2
    if value[-1] or w % 8:
        raise ValueError('Expected a nonidentity point with byte-aligned coordinates')
    return bytes([2 | value[w]]) + c.integer(value[:w]).to_bytes(w//8, 'big')
