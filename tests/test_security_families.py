import copy
import hashlib
import math
import unittest

from crucible_schemes import catalogue as catalogue
from crucible_security import bounds, circuits as c, decoding, elliptic as ec, family_bounds, keccak, model, ram, x25519
from upstream.crucible import ec_compressed as reference_ec
from upstream.crucible import dhkem_x25519 as reference_dhkem


class CompleteCurveTests(unittest.TestCase):
    def test_all_small_point_pairs_including_infinity_and_order_two(self):
        for p,a,b in [(7,4,1),(11,1,6),(11,1,0)]:
            points = [None]+[(x,y) for x in range(p) for y in range(p) if (y*y-x*x*x-a*x-b)%p==0]
            for left in points:
                for right in points:
                    machine = c.Gates()
                    result = ec.add(machine,ec.point(left,8),ec.point(right,8),p,a)
                    self.assertEqual(ec.affine(result),reference_ec._add(p,a,left,right))
                    if result[-1]: self.assertEqual(result[:-1],[0]*16)
                    self.assertEqual(machine.count,ec.add_gates(p,8))

    def test_bsgs_recovery_full_hash_and_exact_counts(self):
        for p,a,b,generator,q in [(7,4,1,(0,1),5),(11,1,6,(2,4),13)]:
            for x in range(1,q):
                for r in (1,q-1):
                    X=reference_ec._mul(p,a,generator,x)
                    C=reference_ec._mul(p,a,generator,r)
                    expected=reference_ec._mul(p,a,C,x)
                    machine=c.Gates()
                    public=ec.decompress(machine,ec.encode(ec.point(X,8)),p,a,b)
                    ciphertext=ec.decompress(machine,ec.encode(ec.point(C,8)),p,a,b)
                    result=ec.bsgs_shared(machine,p,a,generator,public,ciphertext,q)
                    self.assertEqual(ec.affine(result),expected)
                    self.assertEqual(machine.count,sum(ec.bsgs_cost(p,q,8).values())+2*ec.decompress_gates(p,8))
                    prefix=b'finite public-input conformance test'
                    material=prefix+ec.encode(result)
                    output=c.sha256(machine,material)
                    self.assertEqual(output,hashlib.sha256(prefix+ec.encode(ec.point(expected,8))).digest())
                    self.assertEqual(machine.count,sum(ec.bsgs_cost(p,q,8).values())+2*ec.decompress_gates(p,8)+c.sha256_gates(len(material)))

    def test_all_actual_parameter_certificates_and_first_public_transcript(self):
        rows=reference_ec._parameters()
        definition=catalogue.construction('dhkem-x25519','curve-compressed-v2')
        for row,config in zip(rows,definition['configurations']):
            self.assertEqual({key:row[key] for key in ('p','a','b','q','g')},
                             {key:config['parameters'][key] for key in ('p','a','b','q','g')})
        # Independent ordinary-arithmetic BSGS on a real research parameter set.
        # This checks the target binding; its Python time is not gate evidence.
        row=rows[0];p,a,q=row['p'],row['a'],row['q'];G=tuple(row['g'])
        X=reference_ec._mul(p,a,G,q-2);C=reference_ec._mul(p,a,G,q-3)
        m,giants,_,_=c.bsgs_shape(q-1);babies={};current=G
        for i in range(m):
            babies[current]=i+1;current=reference_ec._add(p,a,current,G)
        step=reference_ec._mul(p,a,G,q-m);current=X;recovered=None
        for j in range(giants):
            if current in babies:
                recovered=reference_ec._mul(p,a,C,babies[current]+j*m);break
            current=reference_ec._add(p,a,current,step)
        profile=definition['configurations'][0]['alias']
        public,ct=reference_ec._encode(row,X),reference_ec._encode(row,C)
        expected=reference_ec._mul(p,a,C,q-2)
        self.assertEqual(reference_ec._kdf(profile,row,public,ct,recovered),
                         reference_ec._kdf(profile,row,public,ct,expected))


class CompleteDecodingTests(unittest.TestCase):
    def test_sha3_standard_boundaries_and_counted_squeezing(self):
        for length in (0,3,135,136,137,272):
            message=bytes(i%251 for i in range(length))
            for output_length in (32,150):
                machine=c.Gates()
                self.assertEqual(keccak.shake256(machine,message,output_length),hashlib.shake_256(message).digest(output_length))
                self.assertEqual(machine.count,keccak.shake256_gates(length,output_length))

    def test_unranking_exhausts_each_small_constant_weight_domain(self):
        for n in range(2,9):
            for t in range(1,n//2+1):
                machine=c.Gates();table=decoding.pascal(machine,n,t)
                count=math.comb(n,t);b=count.bit_length();u=t.bit_length()
                self.assertEqual(machine.count,5*b*n*t)
                seen=set()
                for rank in range(count):
                    before=machine.count
                    error=decoding.unrank(machine,c.bits(rank,b),n,t,table)
                    self.assertEqual(sum(error),t);seen.add(tuple(error))
                    self.assertEqual(machine.count-before,n*((t+1)*(3*u-1+3*b)+9*b+9*u+2))
                self.assertEqual(len(seen),count)

    def test_both_full_syndrome_searches_and_concrete_kem_key(self):
        # [I_3|T] lists the seven nonzero columns: a binary [7,4,3] code.
        matrix=[[int(value>>i&1) for value in (3,5,6,7)] for i in range(3)]
        for method,search in [('weight',decoding.weight_search),('tail',decoding.tail_search)]:
            cost=decoding.search_cost(7,3,1,method)
            for position in range(7):
                error=[int(i==position) for i in range(7)]
                ciphertext=decoding.syndrome(c.Gates(),matrix,error)
                machine=c.Gates();recovered=search(machine,matrix,ciphertext,1)
                self.assertEqual(recovered,error)
                self.assertEqual(machine.count,cost['preprocessing']+cost['candidates']*cost['per_candidate'])
                material=b'\x01'+decoding.pack(recovered)+decoding.pack(ciphertext)
                self.assertEqual(keccak.shake256(machine,material),hashlib.shake_256(b'\x01'+decoding.pack(error)+decoding.pack(ciphertext)).digest(32))


class PublishedDHKEMTests(unittest.TestCase):
    def test_montgomery_lift_and_exact_counts_on_small_fields(self):
        for p,A in [(13,6),(29,6)]:
            shift=A*pow(3,-1,p)%p
            for u in range(p):
                rhs=(u**3+A*u*u+u)%p
                if not any(v*v%p==rhs for v in range(p)):continue
                machine=c.Gates();point=ec.affine(x25519.lift(machine,bytes([u]),p,A))
                self.assertEqual((point[0]-shift)%p,u)
                self.assertEqual(point[1]*point[1]%p,rhs)
                self.assertEqual(machine.count,x25519.lift_cost(p,8))

    def test_rfc_domain_clamping_and_both_lift_signs(self):
        p,a,q=x25519.P,x25519.SHORT_A,x25519.Q
        X,Y=x25519.GENERATOR
        self.assertEqual((Y*Y-X**3-a*X-x25519.SHORT_B)%p,0)
        self.assertIsNone(reference_ec._mul(p,a,x25519.GENERATOR,q))
        # Public test values from RFC 7748 section 6.1, not live private keys.
        raw=bytearray.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        raw[0]&=248;raw[31]&=127;raw[31]|=64;scalar=int.from_bytes(raw,'little')
        public=reference_ec._mul(p,a,x25519.GENERATOR,scalar)
        self.assertEqual(((public[0]-x25519.SHIFT)%p).to_bytes(32,'little').hex(),
                         '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
        bob_u=int.from_bytes(bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'),'little')
        rhs=(bob_u**3+x25519.A*bob_u*bob_u+bob_u)%p
        root=pow(rhs,(p+3)//8,p)
        if root*root%p!=rhs:root=root*pow(2,(p-1)//4,p)%p
        for sign_c in (1,-1):
            C=((bob_u+x25519.SHIFT)%p,sign_c*root%p)
            for sign_x in (1,-1):
                shared=reference_ec._mul(p,a,C,sign_x*scalar%q)
                result=((shared[0]-x25519.SHIFT)%p).to_bytes(32,'little')
                self.assertEqual(result.hex(),'4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')

    def test_exact_labeled_hkdf_matches_separate_pinned_wrapper(self):
        for raw_dh,ct,pk in [(bytes(32),bytes(32),bytes(32)),(bytes(range(32)),bytes(range(32,64)),b'k'*32)]:
            machine=c.Gates()
            self.assertEqual(x25519.shared_key(machine,raw_dh,ct,pk),reference_dhkem._shared_secret(raw_dh,ct,pk))
            self.assertEqual(machine.count,x25519.hmac_cost(51)+x25519.hmac_cost(92))


class FamilyBindingTests(unittest.TestCase):
    def test_all_new_configurations_have_finite_full_game_bounds(self):
        count=0;methods=set()
        for scheme,release in family_bounds.PINNED:
            definition=catalogue.construction(scheme,release)
            for config in definition['configurations']:
                record=bounds.instantiate(definition,config)[0]
                checked=model.validate(record)
                self.assertTrue(checked['meets_success_target'])
                self.assertEqual(checked['unproved_dependencies'],[])
                converted=ram.from_circuit(record)
                self.assertEqual(model.validate(converted)['total_gates_upper_bound'],checked['total_gates_upper_bound'])
                self.assertEqual(record['cost']['decapsulation_queries'],'0')
                if scheme=='classic-mceliece':methods.add(record['id'].split('-')[1])
                count+=1
            altered=copy.deepcopy(definition);altered['specification_sha256']='0'*64
            with self.assertRaises(ValueError):bounds.instantiate(altered,altered['configurations'][0])
        self.assertEqual(count,106);self.assertEqual(methods,{'tail','weight'})

    def test_non_byte_aligned_syndrome_retains_full_hash_encoding(self):
        definition=catalogue.construction('classic-mceliece','20221023-oqs016-v1')
        config=next(x for x in definition['configurations'] if x['parameters']['parameter_set']=='Classic-McEliece-6960119')
        record=bounds.instantiate(definition,config)[0]
        self.assertEqual(config['sizes']['ciphertext'],194)
        self.assertEqual(int(record['cost']['constants']['hash_and_key_equality']),keccak.shake256_gates(1+870+194)+767)


if __name__=='__main__':unittest.main()
