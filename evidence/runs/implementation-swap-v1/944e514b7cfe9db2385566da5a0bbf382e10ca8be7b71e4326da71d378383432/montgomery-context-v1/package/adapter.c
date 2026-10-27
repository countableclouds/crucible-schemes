/* Alternate implementation of the exact CrucibleDH v7 construction.
 * A Montgomery context for the fixed public modulus is prepared in ce_open;
 * initialization is measured separately and its storage remains in process RSS.
 * No per-key state is cached. Side channels are outside this evaluation baseline.
 * Fixed public group certificates are checked separately at package admission.
 */
#include "ce_kem.h"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <stdint.h>

typedef struct {
    BIGNUM *p,*q,*g,*m,*pminus;
    BN_MONT_CTX *mont;
    size_t width,secret_width;
    const char *profile;
} CrucibleDH;

static void release(CrucibleDH *s) {
    if (!s) return;
    BN_MONT_CTX_free(s->mont);BN_free(s->p);BN_free(s->q);BN_free(s->g);BN_free(s->m);BN_free(s->pminus);free(s);
}
int ce_open(const ce_config *config,void **state) {
    CrucibleDH *s=calloc(1,sizeof(*s));if(!s)return CE_ERROR;
    const char *p=ce_param(config,"p"),*q=ce_param(config,"q"),*g=ce_param(config,"g"),*m=ce_param(config,"exponent_upper_bound");
    s->profile=ce_param(config,"transcript_profile");
    if(!p||!q||!g||!m||!s->profile||!BN_hex2bn(&s->p,p)||!BN_hex2bn(&s->q,q)||!BN_hex2bn(&s->g,g)||!BN_hex2bn(&s->m,m))goto fail;
    if(BN_num_bits(s->p)>3072||BN_is_negative(s->m)||BN_is_zero(s->m)||BN_cmp(s->m,s->q)>=0)goto fail;
    s->width=(size_t)BN_num_bytes(s->p);s->secret_width=(size_t)BN_num_bytes(s->m);
    if(config->capacities[0]!=s->width||config->capacities[1]!=s->secret_width||config->capacities[2]!=s->width||config->capacities[3]!=32)goto fail;
    s->pminus=BN_dup(s->p);if(!s->pminus||!BN_sub_word(s->pminus,1))goto fail;
    if(!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,NULL))goto fail;
    BN_CTX *setup=BN_CTX_new();s->mont=BN_MONT_CTX_new();
    int ready=setup&&s->mont&&BN_MONT_CTX_set(s->mont,s->p,setup);
    BN_CTX_free(setup);if(!ready)goto fail;
    *state=s;return CE_OK;
fail:release(s);return CE_ERROR;
}
void ce_close(void *state){release(state);}
static int frame(EVP_MD_CTX *h,const unsigned char *data,size_t n) {
    if(n>UINT32_MAX)return 0;
    unsigned char len[4]={(unsigned char)(n>>24),(unsigned char)(n>>16),(unsigned char)(n>>8),(unsigned char)n};
    return EVP_DigestUpdate(h,len,4)&&EVP_DigestUpdate(h,data,n);
}
static int kdf(CrucibleDH *s,const unsigned char *pk,const unsigned char *ct,const BIGNUM *shared,unsigned char *out) {
    static const unsigned char domain[]="crucible/teaching-dh-kem/v7/shared-secret\0";
    unsigned char encoded[384];unsigned int length=0;int ok=0;
    EVP_MD_CTX *h=EVP_MD_CTX_new();
    if(!h||!EVP_DigestInit_ex(h,EVP_sha256(),NULL)||!EVP_DigestUpdate(h,domain,sizeof(domain)-1)||!frame(h,(const unsigned char *)s->profile,strlen(s->profile)))goto end;
    const BIGNUM *values[]={s->p,s->q,s->g};
    for(int i=0;i<3;i++)if(BN_bn2binpad(values[i],encoded,(int)s->width)!=(int)s->width||!frame(h,encoded,s->width))goto end;
    if(!frame(h,pk,s->width)||!frame(h,ct,s->width)||BN_bn2binpad(shared,encoded,(int)s->width)!=(int)s->width||!frame(h,encoded,s->width)||!EVP_DigestFinal_ex(h,out,&length)||length!=32)goto end;
    ok=1;
end:OPENSSL_cleanse(encoded,sizeof(encoded));EVP_MD_CTX_free(h);return ok;
}
static int decode(CrucibleDH *s,ce_input in,BIGNUM *v,BN_CTX *ctx) {
    if(in.length!=s->width||!BN_bin2bn(in.data,(int)in.length,v)||BN_cmp(v,BN_value_one())<=0||BN_cmp(v,s->pminus)>=0)return 0;
    BIGNUM *check=BN_new();int ok=check&&BN_mod_exp_mont(check,v,s->q,s->p,ctx,s->mont)&&BN_is_one(check);BN_free(check);return ok;
}
static int secret(CrucibleDH *s,ce_input encoded,BIGNUM *x) {
    return encoded.length==s->secret_width&&BN_bin2bn(encoded.data,(int)encoded.length,x)&&!BN_is_zero(x)&&BN_cmp(x,s->m)<=0;
}
/* Deterministic helpers exist for differential conformance only. Timed entry
 * points below obtain fresh cryptographic randomness inside each operation. */
int dh_keygen_fixed(void *state,ce_input fixed,ce_buffer *pk,ce_buffer *sk) {
    CrucibleDH *s=state;int rc=CE_ERROR;BN_CTX *ctx=BN_CTX_new();BIGNUM *x=BN_new(),*v=BN_new();
    if(pk->capacity<s->width||sk->capacity<s->secret_width){rc=CE_CAPACITY;goto end;}
    if(!ctx||!x||!v)goto end;
    if(fixed.data){if(!secret(s,fixed,x)){rc=CE_REJECT;goto end;}}
    else if(!BN_priv_rand_range_ex(x,s->m,0,ctx)||!BN_add_word(x,1))goto end;
    if(!BN_mod_exp_mont(v,s->g,x,s->p,ctx,s->mont)||BN_bn2binpad(v,pk->data,(int)s->width)!=(int)s->width||BN_bn2binpad(x,sk->data,(int)s->secret_width)!=(int)s->secret_width)goto end;
    pk->length=s->width;sk->length=s->secret_width;rc=CE_OK;
end:BN_clear_free(x);BN_clear_free(v);BN_CTX_free(ctx);return rc;
}
int ce_keygen(void *state,ce_buffer *pk,ce_buffer *sk){return dh_keygen_fixed(state,(ce_input){NULL,0},pk,sk);}
int dh_encapsulate_fixed(void *state,ce_input pk,ce_input fixed,ce_buffer *ct,ce_buffer *ss) {
    CrucibleDH *s=state;int rc=CE_ERROR;BN_CTX *ctx=BN_CTX_new();BIGNUM *r=BN_new(),*v=BN_new(),*cipher=BN_new(),*shared=BN_new();
    if(ct->capacity<s->width||ss->capacity<32){rc=CE_CAPACITY;goto end;}
    if(!ctx||!r||!v||!cipher||!shared)goto end;
    if(!decode(s,pk,v,ctx)){rc=CE_REJECT;goto end;}
    if(fixed.data){if(!secret(s,fixed,r)){rc=CE_REJECT;goto end;}}
    else if(!BN_priv_rand_range_ex(r,s->m,0,ctx)||!BN_add_word(r,1))goto end;
    if(!BN_mod_exp_mont(cipher,s->g,r,s->p,ctx,s->mont)||!BN_mod_exp_mont(shared,v,r,s->p,ctx,s->mont)||BN_bn2binpad(cipher,ct->data,(int)s->width)!=(int)s->width||!kdf(s,pk.data,ct->data,shared,ss->data))goto end;
    ct->length=s->width;ss->length=32;rc=CE_OK;
end:BN_clear_free(r);BN_free(v);BN_free(cipher);BN_clear_free(shared);BN_CTX_free(ctx);return rc;
}
int ce_encapsulate(void *state,ce_input pk,ce_buffer *ct,ce_buffer *ss){return dh_encapsulate_fixed(state,pk,(ce_input){NULL,0},ct,ss);}
int ce_decapsulate(void *state,ce_input sk,ce_input ct,ce_buffer *ss) {
    CrucibleDH *s=state;int rc=CE_ERROR;unsigned char pk[384];BN_CTX *ctx=BN_CTX_new();BIGNUM *x=BN_new(),*v=BN_new(),*public=BN_new(),*shared=BN_new();
    if(ss->capacity<32){rc=CE_CAPACITY;goto end;}
    if(!ctx||!x||!v||!public||!shared)goto end;
    if(!secret(s,sk,x)||!decode(s,ct,v,ctx)){rc=CE_REJECT;goto end;}
    if(!BN_mod_exp_mont(public,s->g,x,s->p,ctx,s->mont)||BN_bn2binpad(public,pk,(int)s->width)!=(int)s->width||!BN_mod_exp_mont(shared,v,x,s->p,ctx,s->mont)||!kdf(s,pk,ct.data,shared,ss->data))goto end;
    ss->length=32;rc=CE_OK;
end:OPENSSL_cleanse(pk,sizeof(pk));BN_clear_free(x);BN_free(v);BN_free(public);BN_clear_free(shared);BN_CTX_free(ctx);return rc;
}
int ce_self_test(const ce_config *config){(void)config;return CE_UNSUPPORTED;}
