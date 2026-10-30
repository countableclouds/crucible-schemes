"""Finite complete syndrome searches; no random-code or ISD-success heuristic."""
import math
from . import circuits as c


def pascal(g, n, t):
    width = math.comb(n,t).bit_length()
    table = [[c.bits(int(j==0),width) for j in range(t+1)]]
    for _ in range(n):
        previous = table[-1]
        table.append([c.bits(1,width)] + [c.add(g,previous[j-1],previous[j])[0] for j in range(1,t+1)])
    return table


def unrank(g, rank, n, t, table):
    """Uniform schedule for all ranks; even the Pascal-table lookup is charged."""
    width, u = len(rank), max(1,t.bit_length())
    remaining, output = c.bits(t,u), []
    for position in range(n):
        threshold = [0] * width
        for j in range(t+1):
            value = table[n-position-1][j-1] if j else [0]*width
            threshold = c.mux(g,c.equal(g,remaining,c.bits(j,u)),threshold,value)
        reduced, choose = c.subtract(g,rank,threshold)
        rank = c.mux(g,choose,reduced,rank)
        decremented, _ = c.subtract(g,remaining,c.bits(1,u))
        remaining = c.mux(g,choose,remaining,decremented)
        output.append(choose)
    return output


def syndrome(g, tail_matrix, error):
    rows = len(tail_matrix)
    out = []
    for i,row in enumerate(tail_matrix):
        value = error[i]
        for x,y in zip(row,error[rows:]):
            value = g.xor(value,g.and_(x,y))
        out.append(value)
    return out


def weight_search(g, tail_matrix, ciphertext, t):
    r, k = len(tail_matrix), len(tail_matrix[0])
    n, count = r+k, math.comb(r+k,t)
    if not 1 <= t <= n//2:
        raise ValueError('The counted Pascal width assumes 1<=t<=n/2')
    table = pascal(g,n,t)
    width = count.bit_length()
    rank, selected = [0]*width, [0]*n
    for _ in range(count):
        error = unrank(g,rank,n,t,table)
        selected = c.mux(g,c.equal(g,syndrome(g,tail_matrix,error),ciphertext),selected,error)
        rank, _ = c.add(g,rank,c.bits(1,width))
    return selected


def tail_search(g, tail_matrix, ciphertext, t):
    r, k = len(tail_matrix), len(tail_matrix[0])
    n, u = r+k, (r+k).bit_length()
    tail, selected = [0]*k, [0]*n
    for _ in range(1<<k):
        left = syndrome(g,tail_matrix,ciphertext+tail)
        error = left+tail
        weight = [0]*u
        for bit in error:
            weight, _ = c.add(g,weight,[bit]+[0]*(u-1))
        selected = c.mux(g,c.equal(g,weight,c.bits(t,u)),selected,error)
        tail, _ = c.add(g,tail,c.bits(1,k))
    return selected


def search_cost(n, r, t, method):
    k, count = n-r, math.comb(n,t)
    if not (0 < r < n and 1 <= t <= n//2):
        raise ValueError('Invalid syndrome-search dimensions')
    if method == 'tail':
        u = n.bit_length()
        return {'preprocessing':0, 'candidates':1<<k,
                'per_candidate':2*r*k+5*n*u+3*u-1+3*n+5*k}
    if method != 'weight':
        raise ValueError('Unknown search method')
    width, u = count.bit_length(), max(1,t.bit_length())
    unranking = n*((t+1)*(3*u-1+3*width)+9*width+9*u+2)
    return {'preprocessing':5*width*n*t, 'candidates':count,
            'per_candidate':unranking+5*width+2*r*k+3*r-1+3*n}


def pack(bits):
    out = bytearray((len(bits)+7)//8)
    for i,bit in enumerate(bits):
        out[i//8] |= bit << (i%8)
    return bytes(out)
