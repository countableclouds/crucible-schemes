#include "ce_kem.h"
#include <oqs/oqs.h>

/* OQS_KEM contains algorithm metadata/function pointers, not a prepared key.
 * Every timed operation uses the complete serialized liboqs API. */
int ce_open(const ce_config *config,void **state) {
    const char *algorithm=ce_param(config,"algorithm");
    if(!algorithm) return CE_ERROR;
    int rank=!strcmp(algorithm,"ML-KEM-512")?2:!strcmp(algorithm,"ML-KEM-768")?3:!strcmp(algorithm,"ML-KEM-1024")?4:0;
    if(!rank) return CE_UNSUPPORTED;
    const char *names[]={"k","n","q","du","dv","eta1","eta2"};
    const char *expected[]={rank==2?"2":rank==3?"3":"4","256","3329",rank==4?"11":"10",rank==4?"5":"4",rank==2?"3":"2","2"};
    for(size_t i=0;i<7;i++) { const char *v=ce_param(config,names[i]);if(!v||strcmp(v,expected[i])) return CE_ERROR; }
    OQS_init(); OQS_KEM *kem=OQS_KEM_new(algorithm);
    if(!kem) { OQS_destroy();return CE_UNSUPPORTED; }
    if(kem->length_public_key!=config->capacities[0] || kem->length_secret_key!=config->capacities[1] ||
       kem->length_ciphertext!=config->capacities[2] || kem->length_shared_secret!=config->capacities[3]) {
        OQS_KEM_free(kem);OQS_destroy();return CE_ERROR;
    }
    *state=kem;return CE_OK;
}
void ce_close(void *state) { OQS_KEM_free(state);OQS_destroy(); }
int ce_keygen(void *state,ce_buffer *pk,ce_buffer *sk) {
    OQS_KEM *k=state;
    if(pk->capacity<k->length_public_key||sk->capacity<k->length_secret_key) return CE_CAPACITY;
    if(OQS_KEM_keypair(k,pk->data,sk->data)!=OQS_SUCCESS) return CE_ERROR;
    pk->length=k->length_public_key;sk->length=k->length_secret_key;return CE_OK;
}
int ce_encapsulate(void *state,ce_input pk,ce_buffer *ct,ce_buffer *ss) {
    OQS_KEM *k=state;
    if(pk.length!=k->length_public_key) return CE_REJECT;
    if(ct->capacity<k->length_ciphertext||ss->capacity<k->length_shared_secret) return CE_CAPACITY;
    if(OQS_KEM_encaps(k,ct->data,ss->data,pk.data)!=OQS_SUCCESS) return CE_ERROR;
    ct->length=k->length_ciphertext;ss->length=k->length_shared_secret;return CE_OK;
}
int ce_decapsulate(void *state,ce_input sk,ce_input ct,ce_buffer *ss) {
    OQS_KEM *k=state;
    if(sk.length!=k->length_secret_key||ct.length!=k->length_ciphertext) return CE_REJECT;
    if(ss->capacity<k->length_shared_secret) return CE_CAPACITY;
    if(OQS_KEM_decaps(k,ss->data,ct.data,sk.data)!=OQS_SUCCESS) return CE_ERROR;
    ss->length=k->length_shared_secret;return CE_OK;
}
int ce_self_test(const ce_config *config) { (void)config;return CE_UNSUPPORTED; }
