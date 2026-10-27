#include "ce_kem.h"
#include "sntrup_research_core.h"
#include <stdlib.h>

typedef struct { size_t pk, sk, ct; } NtruState;
int ce_open(const ce_config *config, void **state) {
    if (!ntru_configure(config->id, config->capacities)) return CE_ERROR;
    NtruState *s = malloc(sizeof(*s)); if (!s) return CE_ERROR;
    s->pk = config->capacities[0]; s->sk = config->capacities[1]; s->ct = config->capacities[2];
    *state = s; return CE_OK;
}
void ce_close(void *state) { free(state); }
int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    NtruState *s = state;
    if (pk->capacity < s->pk || sk->capacity < s->sk) return CE_CAPACITY;
    ntru_keygen(pk->data, sk->data); pk->length = s->pk; sk->length = s->sk; return CE_OK;
}
int ce_encapsulate(void *state, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    NtruState *s = state;
    if (pk.length != s->pk) return CE_REJECT;
    if (ct->capacity < s->ct || ss->capacity < 32) return CE_CAPACITY;
    ntru_encapsulate(ct->data, ss->data, pk.data); ct->length = s->ct; ss->length = 32; return CE_OK;
}
int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    NtruState *s = state;
    if (sk.length != s->sk || ct.length != s->ct) return CE_REJECT;
    if (ss->capacity < 32) return CE_CAPACITY;
    ntru_decapsulate(ss->data, ct.data, sk.data); ss->length = 32; return CE_OK;
}
int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
