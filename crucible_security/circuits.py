"""Executable AND/XOR/NOT circuit recipes and conservative closed-form counts.

Python is an interpreter for the circuit, not the unit of attack work. Constants,
wires, permutations and fanout are free. No secret-dependent host branching is
used to choose the circuit. Keeping all intermediates gives a simple storage
upper bound; these recipes do not assume free random-access memory.
"""


class Gates:
    def __init__(self):
        self.count = 0

    def xor(self, a, b):
        self.count += 1
        return a ^ b

    def and_(self, a, b):
        self.count += 1
        return a & b

    def not_(self, a):
        self.count += 1
        return a ^ 1


def bits(value, width):
    if type(value) is not int or type(width) is not int or width < 1 or not 0 <= value < 1 << width:
        raise ValueError("Unsigned value must fit its declared width")
    return [(value >> i) & 1 for i in range(width)]


def integer(value):
    return sum(b << i for i, b in enumerate(value))


def add(g, a, b, carry=0):
    if len(a) != len(b) or not a:
        raise ValueError("Equal positive widths required")
    out = []
    for x, y in zip(a, b):
        t = g.xor(x, y)
        out.append(g.xor(t, carry))
        carry = g.xor(g.and_(x, y), g.and_(t, carry))
    return out, carry


def subtract(g, a, b):
    out, carry = add(g, a, [g.not_(x) for x in b], 1)
    return out, g.not_(carry)  # borrow means a < b


def mux(g, choose_b, a, b):
    return [g.xor(x, g.and_(choose_b, g.xor(x, y))) for x, y in zip(a, b)]


def equal(g, a, b):
    if len(a) != len(b) or not a:
        raise ValueError("Equal positive widths required")
    xs = [g.not_(g.xor(x, y)) for x, y in zip(a, b)]
    out = xs[0]
    for x in xs[1:]:
        out = g.and_(out, x)
    return out


def add_mod(g, a, b, modulus):
    # Inputs are residues. Their sum is below 2p, so one subtraction suffices.
    total, _ = add(g, a + [0], b + [0])
    reduced, borrow = subtract(g, total, modulus + [0])
    return mux(g, borrow, reduced, total)[:-1]


def mul_mod(g, a, b, modulus):
    result = [0] * len(a)
    running = a
    for bit in b:
        candidate = add_mod(g, result, running, modulus)
        result = mux(g, bit, result, candidate)
        running = add_mod(g, running, running, modulus)
    return result


def power_mod(g, base, exponent, modulus):
    if type(exponent) is not int or exponent < 0:
        raise ValueError("Fixed nonnegative exponent required")
    out = bits(1, len(base))
    for bit in bin(exponent)[2:]:
        out = mul_mod(g, out, out, modulus)
        if bit == "1":  # branch only on the fixed public exponent
            out = mul_mod(g, out, base, modulus)
    return out


def mul_mod_gates(width):
    # Each add_mod uses 14(w+1)+1 gates; two plus a 3w mux per bit.
    return width * (31 * width + 30)


def equality_gates(width):
    return 3 * width - 1


SHA256_BLOCK_GATES = 128768
SHA256_INITIAL = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
SHA256_K = (
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)


def _ror(a, n):
    return [a[(i+n) % 32] for i in range(32)]


def _shr(a, n):
    return a[n:] + [0] * n


def _xor3(g, a, b, c):
    return [g.xor(g.xor(x, y), z) for x, y, z in zip(a, b, c)]


def _sum(g, *words):
    out = words[0]
    for word in words[1:]:
        out, _ = add(g, out, word)
    return out


def sha256(g, message):
    """Evaluate the explicit unoptimized FIPS 180-4 circuit for a byte string."""
    length = len(message)
    if length >= 1 << 61:
        raise ValueError("SHA-256 length limit")
    padded = message + b"\x80" + b"\x00" * ((55-length) % 64) + (8*length).to_bytes(8, "big")
    state = [bits(x, 32) for x in SHA256_INITIAL]
    for offset in range(0, len(padded), 64):
        block = padded[offset:offset+64]
        words = [bits(int.from_bytes(block[i:i+4], "big"), 32) for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = _xor3(g, _ror(words[i-15], 7), _ror(words[i-15], 18), _shr(words[i-15], 3))
            s1 = _xor3(g, _ror(words[i-2], 17), _ror(words[i-2], 19), _shr(words[i-2], 10))
            words.append(_sum(g, words[i-16], s0, words[i-7], s1))
        a,b,c,d,e,f,hg,h = state
        for word, constant in zip(words, SHA256_K):
            s1 = _xor3(g, _ror(e,6), _ror(e,11), _ror(e,25))
            choose = [g.xor(g.and_(x,y),g.and_(g.not_(x),z)) for x,y,z in zip(e,f,hg)]
            t1 = _sum(g, h, s1, choose, bits(constant,32), word)
            s0 = _xor3(g, _ror(a,2), _ror(a,13), _ror(a,22))
            majority = [g.xor(g.xor(g.and_(x,y),g.and_(x,z)),g.and_(y,z)) for x,y,z in zip(a,b,c)]
            t2 = _sum(g, s0, majority)
            a,b,c,d,e,f,hg,h = _sum(g,t1,t2),a,b,c,_sum(g,d,t1),e,f,hg
        state = [_sum(g,x,y) for x,y in zip(state,(a,b,c,d,e,f,hg,h))]
    return b"".join(integer(x).to_bytes(4,"big") for x in state)


def sha256_gates(message_bytes):
    if type(message_bytes) is not int or not 0 <= message_bytes < 1 << 61:
        raise ValueError("SHA-256 length limit")
    return ((message_bytes + 9 + 63) // 64) * SHA256_BLOCK_GATES


def dh_shared(g, modulus, generator, public_key, ciphertext, candidates, width):
    """Fixed schedule: enumerate all x=1..M, using only public inputs."""
    p = bits(modulus,width)
    gg,cc = bits(generator,width),bits(ciphertext,width)
    target = bits(public_key,width)
    gx = cx = bits(1,width)
    selected = bits(0,width)
    for _ in range(candidates):
        gx = mul_mod(g,gx,gg,p)
        cx = mul_mod(g,cx,cc,p)
        selected = mux(g,equal(g,gx,target),selected,cx)
    return integer(selected)


def rsa_preimage(g, modulus, ciphertext, exponent, width, candidate_bits=None):
    """Exhaustive finite-domain inversion; intended only for tiny circuit tests."""
    p,target = bits(modulus,width),bits(ciphertext,width)
    selected = bits(0,width)
    candidate_bits = width if candidate_bits is None else candidate_bits
    if type(candidate_bits) is not int or not 1 <= candidate_bits <= width or modulus >= 1 << candidate_bits:
        raise ValueError("Candidate range must cover the modulus within its encoding width")
    for value in range(1 << candidate_bits):
        candidate = bits(value,width)
        _,inside = subtract(g,candidate,p)
        base = mux(g,inside,bits(0,width),candidate)
        encrypted = power_mod(g,base,exponent,p)
        match = g.and_(inside,equal(g,encrypted,target))
        selected = mux(g,match,selected,candidate)
    return integer(selected)


def variable_power_mod(g, base, exponent_bits, modulus):
    out = bits(1, len(base))
    for bit in reversed(exponent_bits):
        square = mul_mod(g, out, out, modulus)
        product = mul_mod(g, square, base, modulus)
        out = mux(g, bit, square, product)
    return out


def bitonic_sort(g, rows, key_width):
    """Fixed compare/swap network. Rows are little-endian key then payload."""
    size = len(rows)
    if not size or size & (size-1):
        raise ValueError("Sorting network requires a power-of-two size")
    rows = [row[:] for row in rows]
    k = 2
    while k <= size:
        j = k//2
        while j:
            for i in range(size):
                partner = i ^ j
                if partner <= i:
                    continue
                a, b = rows[i], rows[partner]
                if i & k:  # descending; public network wiring only
                    _, swap = subtract(g, a[:key_width], b[:key_width])
                else:
                    _, swap = subtract(g, b[:key_width], a[:key_width])
                rows[i] = mux(g, swap, a, b)
                rows[partner] = mux(g, swap, b, a)
            j //= 2
        k *= 2
    return rows


def bsgs_shape(candidates):
    import math
    if type(candidates) is not int or candidates < 1:
        raise ValueError("Positive interval required")
    m = math.isqrt(candidates)
    if m*m < candidates:
        m += 1
    giant_count = (candidates+m-1)//m
    size = 1 << (m+giant_count-1).bit_length()
    return m, giant_count, size, m.bit_length()


def dh_bsgs_shared(g, modulus, group_order, generator, public_key, ciphertext, candidates, width):
    """Deterministic BSGS with a charged sorting network, not free RAM lookups."""
    m, giant_count, size, index_width = bsgs_shape(candidates)
    p, generator_bits = bits(modulus,width),bits(generator,width)
    exponent = group_order - m % group_order
    inverse_step = power_mod(g,generator_bits,exponent,p)
    rows = []
    running = generator_bits
    for i in range(m):
        rows.append(running+[0,0]+bits(i,index_width))
        if i+1 < m:
            running = mul_mod(g,running,generator_bits,p)
    running = bits(public_key,width)
    for j in range(giant_count):
        rows.append(running+[0,1]+bits(j,index_width))
        if j+1 < giant_count:
            running = mul_mod(g,running,inverse_step,p)
    rows.extend([bits(0,width)+[1,0]+bits(0,index_width) for _ in range(size-len(rows))])
    rows = bitonic_sort(g,rows,width+1)
    chosen_i = chosen_j = bits(0,index_width)
    for a,b in zip(rows,rows[1:]):
        matched = g.and_(equal(g,a[:width+1],b[:width+1]),g.xor(a[width+1],b[width+1]))
        i = mux(g,a[width+1],a[width+2:],b[width+2:])
        j = mux(g,a[width+1],b[width+2:],a[width+2:])
        chosen_i = mux(g,matched,chosen_i,i)
        chosen_j = mux(g,matched,chosen_j,j)
    out_width = 2*index_width+1
    product = bits(0,out_width)
    # Iterate over every bit: zero terms are retained to make the count simple.
    for shift in range(index_width):
        term = ([0]*shift+chosen_j+[0]*out_width)[:out_width] if (m>>shift)&1 else bits(0,out_width)
        product,_ = add(g,product,term)
    exponent_bits,_ = add(g,product,chosen_i+[0]*(out_width-index_width),1)
    return integer(variable_power_mod(g,bits(ciphertext,width),exponent_bits,p))


def unsigned_product(g, a, b):
    """Low w bits of an unsigned product, using exactly 6*w*w gates."""
    if len(a) != len(b):
        raise ValueError("Equal widths required")
    w=len(a);out=bits(0,w)
    for i,bit in enumerate(b):
        term=[g.and_(bit,x) for x in a]
        out,_=add(g,out,([0]*i+term)[:w])
    return out


def divide(g, numerator, divisor):
    """Restoring division by a positive unsigned divisor; return quotient/remainder."""
    w=len(divisor);remainder=bits(0,w);quotient=[]
    for bit in reversed(numerator):
        shifted=[bit]+remainder
        reduced,borrow=subtract(g,shifted,divisor+[0])
        remainder=mux(g,borrow,reduced,shifted)[:-1]
        quotient.append(g.not_(borrow))
    return list(reversed(quotient)),remainder


def division_gates(numerator_width, divisor_width):
    return numerator_width*(9*(divisor_width+1)+2)


def rsa_trial_division(g, modulus, ciphertext, width, modulus_bits=None):
    """Exact factoring/inversion circuit for the fixed RSA exponent 65537."""
    n=width if modulus_bits is None else modulus_bits
    if type(n) is not int or not 4 <= n <= width or modulus.bit_length()!=n:
        raise ValueError("Declare the actual modulus bit length")
    N=bits(modulus,width);factor=bits(0,width)
    for value in range(2,1<<((n+1)//2)):
        candidate=bits(value,width)
        _,remainder=divide(g,N,candidate)
        factor=mux(g,equal(g,remainder,bits(0,width)),factor,candidate)
    other,_=divide(g,N,factor)
    a,_=subtract(g,factor,bits(1,width));b,_=subtract(g,other,bits(1,width))
    phi=unsigned_product(g,a,b)
    exponent=bits(65537,17)
    _,residue=divide(g,phi,exponent)
    inverse=power_mod(g,residue,65535,exponent)
    k,_=subtract(g,exponent,inverse)
    wide=width+17
    numerator=unsigned_product(g,phi+[0]*17,k+[0]*width)
    numerator,_=add(g,numerator,bits(1,wide))
    private,_=divide(g,numerator,exponent)
    return integer(variable_power_mod(g,bits(ciphertext,width),private[:width],N))
