/* KEM operations and RFC vectors adapted from the archived dhkem_driver.c.
 * This file contains no benchmark clocks, statistics or memory instrument. */
#include "ce_kem.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/provider.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int ce_open(const ce_config *config,void **state) {
    const char *id=ce_param(config,"kem_id");if(!id||strcmp(id,"32")) return CE_UNSUPPORTED;
    for(size_t i=0;i<4;i++) if(config->capacities[i]!=32) return CE_ERROR;
    if(!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,NULL)) return CE_ERROR;
    *state=OSSL_PROVIDER_load(NULL,"default");return *state?CE_OK:CE_ERROR;
}
void ce_close(void *state) { OSSL_PROVIDER_unload(state);OPENSSL_cleanup(); }
static void die(void) { exit(70); }
static void wipe(void *p,size_t n) { volatile unsigned char *b=p;while(n--) *b++=0; }
typedef struct { unsigned char *pk,*sk,*ct,*ss,*expected; } Context;
static int keygen(Context *c,unsigned char *fixed_ikm) {
    unsigned char random_ikm[32]; int ok=0;
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,"X25519","provider=default"); EVP_PKEY *key=NULL;
    if(!fixed_ikm && RAND_priv_bytes_ex(NULL,random_ikm,32,0)!=1) goto done;
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_DHKEM_IKM,fixed_ikm?fixed_ikm:random_ikm,32),OSSL_PARAM_construct_end()};
    size_t pk_len=32,sk_len=32;
    if(!ctx||EVP_PKEY_keygen_init(ctx)!=1||EVP_PKEY_CTX_set_params(ctx,params)!=1||EVP_PKEY_generate(ctx,&key)!=1) goto done;
    ok=EVP_PKEY_get_raw_public_key(key,c->pk,&pk_len)==1 && pk_len==32 &&
       EVP_PKEY_get_raw_private_key(key,c->sk,&sk_len)==1 && sk_len==32;
done:
    EVP_PKEY_free(key); EVP_PKEY_CTX_free(ctx); wipe(random_ikm,32); return ok?0:1;
}
static int encapsulate(Context *c,unsigned char *fixed_ikm) {
    EVP_PKEY *key=EVP_PKEY_new_raw_public_key_ex(NULL,"X25519","provider=default",c->pk,32);
    EVP_PKEY_CTX *ctx=key?EVP_PKEY_CTX_new_from_pkey(NULL,key,"provider=default"):NULL;
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,fixed_ikm,32),OSSL_PARAM_construct_end()};
    size_t ct_len=32,ss_len=32;
    int ok=ctx && EVP_PKEY_encapsulate_init(ctx,fixed_ikm?params:NULL)==1 &&
           EVP_PKEY_encapsulate(ctx,c->ct,&ct_len,c->ss,&ss_len)==1 && ct_len==32 && ss_len==32;
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key); return ok?0:1;
}
static int decapsulate(Context *c) {
    /* Import the serialized 32-byte secret on every call; computing its public
     * key for the KEM context is charged here, not cached outside the interval. */
    EVP_PKEY *key=EVP_PKEY_new_raw_private_key_ex(NULL,"X25519","provider=default",c->sk,32);
    EVP_PKEY_CTX *ctx=key?EVP_PKEY_CTX_new_from_pkey(NULL,key,"provider=default"):NULL;
    size_t ss_len=32;
    int ok=ctx && EVP_PKEY_decapsulate_init(ctx,NULL)==1 &&
           EVP_PKEY_decapsulate(ctx,c->ss,&ss_len,c->ct,32)==1 && ss_len==32;
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key); return ok?0:1;
}
static void unhex(const char *hex,unsigned char *out) {
    if(strlen(hex)!=64) die(); for(int i=0;i<32;i++) { unsigned v; if(sscanf(hex+2*i,"%2x",&v)!=1) die(); out[i]=(unsigned char)v; }
}
static void conformance(void) {
    /* RFC 9180 A.1.1 and A.1.2: only their common, unauthenticated KEM layer. */
    const char *vectors[][5]={
        {"6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037","3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d","7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234","37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431","fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"},
        {"d4a09d09f575fef425905d2ab396c1449141463f698f8efdb7accfaff8995098","9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366","78628c354e46f3e169bd231be7b2ff1c77aa302460a26dbfa15515684c00130b","0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b","727699f009ffe3c076315019c69648366b69171439bd7dd0807743bde76986cd"}
    };
    for(size_t i=0;i<2;i++) {
        unsigned char buffers[5][32]={{0}}; Context c={buffers[0],buffers[1],buffers[2],buffers[3],buffers[4]}; unsigned char ikm[32],pk[32],enc[32];
        unhex(vectors[i][0],ikm); unhex(vectors[i][1],pk);
        if(keygen(&c,ikm)||memcmp(c.pk,pk,32)) die();
        unhex(vectors[i][2],ikm); unhex(vectors[i][3],enc); unhex(vectors[i][4],c.expected);
        if(encapsulate(&c,ikm)||memcmp(c.ct,enc,32)||memcmp(c.ss,c.expected,32)) die();
        if(decapsulate(&c)||memcmp(c.ss,c.expected,32)) die();
        memset(c.pk,0,32); if(encapsulate(&c,NULL)==0) die();
        memset(c.ct,0,32); if(decapsulate(&c)==0) die();
        wipe(buffers,sizeof(buffers)); wipe(ikm,32);
    }
}
int ce_keygen(void *state,ce_buffer *pk,ce_buffer *sk) {
    (void)state;if(pk->capacity<32||sk->capacity<32) return CE_CAPACITY;
    Context c={pk->data,sk->data,NULL,NULL,NULL};
    if(keygen(&c,NULL)) return CE_ERROR;
    pk->length=sk->length=32;return CE_OK;
}
int ce_encapsulate(void *state,ce_input pk,ce_buffer *ct,ce_buffer *ss) {
    (void)state;if(pk.length!=32) return CE_REJECT;
    if(ct->capacity<32||ss->capacity<32) return CE_CAPACITY;
    Context c={(unsigned char *)pk.data,NULL,ct->data,ss->data,NULL};
    if(encapsulate(&c,NULL)) return CE_REJECT;
    ct->length=ss->length=32;return CE_OK;
}
int ce_decapsulate(void *state,ce_input sk,ce_input ct,ce_buffer *ss) {
    (void)state;if(sk.length!=32||ct.length!=32) return CE_REJECT;
    if(ss->capacity<32) return CE_CAPACITY;
    Context c={NULL,(unsigned char *)sk.data,(unsigned char *)ct.data,ss->data,NULL};
    if(decapsulate(&c)) return CE_REJECT;
    ss->length=32;return CE_OK;
}
int ce_self_test(const ce_config *config) {
    void *state=NULL;int status=ce_open(config,&state);if(status) return status;
    conformance();ce_close(state);return CE_OK;
}
