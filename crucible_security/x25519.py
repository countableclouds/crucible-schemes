"""RFC 9180 base DHKEM attack wrapper for the complete EC BSGS recipe."""
from . import circuits as c, elliptic as ec

P = 2**255-19
Q = 2**252+27742317777372353535851937790883648493
A = 486662
V = 14781619447589544791020593568409986887264606134616475288964881837755586237401
SHIFT = A*pow(3,-1,P)%P
SHORT_A = (1-A*SHIFT)%P
SHORT_B = (2*SHIFT**3-SHIFT)%P
GENERATOR = ((9+SHIFT)%P,V)


def domain_cost(p=P, w=256):
    # Derive inverse(3), shift, both short coefficients and sqrt(-1).
    e=p-2;f=(p-1)//4
    return (e.bit_length()+e.bit_count()+f.bit_length()+f.bit_count()+4)*c.mul_mod_gates(w)+2*(14*w+15)+2*(14*w+1)


def lift(g, encoded, p=P, coefficient=A):
    if p%8 != 5:
        raise ValueError('This lift requires a prime congruent to 5 mod 8')
    w=8*len(encoded);pp=c.bits(p,w);u=c.bits(int.from_bytes(encoded,'little'),w)
    square=c.mul_mod(g,u,u,pp)
    cube=c.mul_mod(g,square,u,pp)
    quadratic=c.mul_mod(g,c.bits(coefficient,w),square,pp)
    rhs=c.add_mod(g,c.add_mod(g,cube,quadratic,pp),u,pp)
    root=c.power_mod(g,rhs,(p+3)//8,pp)
    correct=c.equal(g,c.mul_mod(g,root,root,pp),rhs)
    alternative=c.mul_mod(g,root,c.bits(pow(2,(p-1)//4,p),w),pp)
    root=c.mux(g,correct,alternative,root)
    x=c.add_mod(g,u,c.bits(coefficient*pow(3,-1,p)%p,w),pp)
    return x+root+[0]


def lift_cost(p=P,w=256):
    exponent=(p+3)//8
    return (exponent.bit_length()+exponent.bit_count()+5)*c.mul_mod_gates(w)+3*(14*w+15)+6*w-1


def hmac_sha256(g,key,message):
    if len(key)>64:
        raise ValueError('This recipe requires a key no longer than one block')
    key=key+bytes(64-len(key));inner=bytearray();outer=bytearray()
    for byte in key:
        word=c.bits(byte,8)
        inner.append(c.integer([g.xor(x,y) for x,y in zip(word,c.bits(0x36,8))]))
        outer.append(c.integer([g.xor(x,y) for x,y in zip(word,c.bits(0x5c,8))]))
    return c.sha256(g,bytes(outer)+c.sha256(g,bytes(inner)+message))


def hmac_cost(message_bytes):
    return 1024+c.sha256_gates(64+message_bytes)+c.sha256_gates(96)


def shared_key(g,raw_dh,ciphertext,public_key):
    if any(len(value)!=32 for value in (raw_dh,ciphertext,public_key)):
        raise ValueError('The pinned KEM requires 32-byte values')
    suite=b'KEM\x00\x20';prefix=b'HPKE-v1'+suite
    prk=hmac_sha256(g,bytes(32),prefix+b'eae_prk'+raw_dh)
    return hmac_sha256(g,prk,b'\x00\x20'+prefix+b'shared_secret'+ciphertext+public_key+b'\x01')


def recover(g,public_key,ciphertext):
    public,enc=lift(g,public_key),lift(g,ciphertext)
    shared=ec.bsgs_shared(g,P,SHORT_A,GENERATOR,public,enc,Q)
    u=ec.sub_mod(g,shared[:256],c.bits(SHIFT,256),c.bits(P,256))
    return shared_key(g,c.integer(u).to_bytes(32,'little'),ciphertext,public_key)


def cost():
    result=ec.bsgs_cost(P,Q,256)
    result['preprocessing']+=domain_cost()
    result['decode_inputs']=2*lift_cost()
    result['encode_shared_u']=14*256+1
    result['hash_and_key_equality']=hmac_cost(51)+hmac_cost(92)+c.equality_gates(256)
    return result
