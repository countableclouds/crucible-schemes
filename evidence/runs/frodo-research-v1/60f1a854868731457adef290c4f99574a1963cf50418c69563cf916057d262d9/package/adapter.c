/* Portable native Frodo plus the preserved research private-key validation. */
#include "ce_kem.h"
#include "construction.h"

int ce_open(const ce_config *config, void **state) {
    if (strcmp(config->id, EXPECTED_CONFIGURATION) ||
        config->capacities[0] != PK_BYTES || config->capacities[1] != SK_BYTES ||
        config->capacities[2] != CT_BYTES || config->capacities[3] != SS_BYTES)
        return CE_ERROR;
    OQS_init();
    if (OQS_randombytes_switch_algorithm(OQS_RAND_alg_system) != OQS_SUCCESS)
        return CE_ERROR;
    *state = NULL;
    return CE_OK;
}

void ce_close(void *state) { (void)state; OQS_destroy(); }

int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    (void)state;
    if (pk->capacity < PK_BYTES || sk->capacity < SK_BYTES) return CE_CAPACITY;
    if (KEYGEN(pk->data, sk->data)) return CE_ERROR;
    pk->length = PK_BYTES; sk->length = SK_BYTES;
    return CE_OK;
}

int ce_encapsulate(void *state, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    (void)state;
    if (pk.length != PK_BYTES) return CE_REJECT;
    if (ct->capacity < CT_BYTES || ss->capacity < SS_BYTES) return CE_CAPACITY;
    if (ENCAPS(ct->data, ss->data, pk.data)) return CE_ERROR;
    ct->length = CT_BYTES; ss->length = SS_BYTES;
    return CE_OK;
}

int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    unsigned char pkh[SS_BYTES];
    (void)state;
    if (sk.length != SK_BYTES || ct.length != CT_BYTES) return CE_REJECT;
    if (ss->capacity < SS_BYTES) return CE_CAPACITY;
    OQS_SHA3_shake128(pkh, sizeof(pkh), sk.data + SS_BYTES, PK_BYTES);
    if (OQS_MEM_secure_bcmp(pkh, sk.data + SK_BYTES - SS_BYTES, SS_BYTES))
        return CE_REJECT;
    if (DECAPS(ss->data, ct.data, sk.data)) return CE_ERROR;
    ss->length = SS_BYTES;
    return CE_OK;
}

int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
