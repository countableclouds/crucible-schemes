/* DELIBERATELY INSECURE TEST FIXTURE. Byte copying, not cryptography.
 * Never register, publish or benchmark this as a proposed KEM. */
#include "ce_kem.h"
#include <stdio.h>
#include <stdlib.h>
typedef struct { unsigned counter;const char *mode; } State;
int ce_open(const ce_config *config,void **state) {
    State *s=calloc(1,sizeof(*s));if(!s) return CE_ERROR;
    s->mode=ce_param(config,"mode");*state=s;
    if(!strcmp(s->mode,"noisy")) puts("TEST-SECRET-MUST-NOT-BE-ARCHIVED");
    return CE_OK;
}
void ce_close(void *state) { free(state); }
int ce_keygen(void *state,ce_buffer *pk,ce_buffer *sk) {
    State *s=state;static const unsigned char lengths[]={2,9,7};
    size_t n=lengths[(s->counter++)%3];
    if(!strcmp(s->mode,"failure")&&s->counter==2) return CE_ERROR;
    if(!strcmp(s->mode,"capacity")) return CE_CAPACITY;
    if(n>pk->capacity||sk->capacity<1) return CE_CAPACITY;
    memset(pk->data,0,n);pk->data[0]=(unsigned char)n;sk->data[0]=(unsigned char)n;
    pk->length=!strcmp(s->mode,"wrong-length")?1:n;sk->length=1;
    if(!strcmp(s->mode,"guard")) pk->data[pk->capacity]=0;
    return CE_OK;
}
int ce_encapsulate(void *state,ce_input pk,ce_buffer *ct,ce_buffer *ss) {
    (void)state;if(!pk.length) return CE_REJECT;
    size_t n=pk.data[0]==2?9:pk.data[0]==9?2:7;
    if(ct->capacity<n||ss->capacity<1) return CE_CAPACITY;
    memset(ct->data,0,n);ct->data[0]=pk.data[0];ss->data[0]=pk.data[0];ct->length=n;ss->length=1;return CE_OK;
}
int ce_decapsulate(void *state,ce_input sk,ce_input ct,ce_buffer *ss) {
    State *s=state;if(sk.length!=1||!ct.length) return CE_REJECT;
    if(!ss->capacity) return CE_CAPACITY;
    ss->data[0]=ct.data[0]+(!strcmp(s->mode,"disagree")?1:0);ss->length=1;return CE_OK;
}
int ce_self_test(const ce_config *config) { (void)config;return CE_UNSUPPORTED; }
