/* Diagnostic only. One keygen, one allowlisted numeric readout, no key output. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <sys/resource.h>
#include "adapter.c"
#include "config_table.h"

int main(int argc, char **argv) {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || argc != 2) return 64;
    const ce_config *config = NULL;
    for (size_t i = 0; i < ce_config_count; ++i)
        if (!strcmp(argv[1], ce_configs[i].id)) config = &ce_configs[i];
    if (!config) return 64;
    void *state = NULL;
    if (ce_open(config, &state) != CE_OK) return 70;
    ce_buffer pk = {calloc(1, config->capacities[0]), config->capacities[0], 0};
    ce_buffer sk = {calloc(1, config->capacities[1]), config->capacities[1], 0};
    if (!pk.data || !sk.data) { free(pk.data); free(sk.data); ce_close(state); return 70; }
    int status = ce_keygen(state, &pk, &sk);
    size_t public_bytes = pk.length, private_bytes = sk.length;
    OPENSSL_cleanse(pk.data, pk.capacity); OPENSSL_cleanse(sk.data, sk.capacity);
    free(pk.data); free(sk.data); ce_close(state);
    printf("{\"ce_status\":%d,\"reason\":\"%s\",\"candidates\":%u,\"pairs\":%u,"
           "\"public_bytes\":%zu,\"private_bytes\":%zu}\n",
           status, rsa_diag.reason, rsa_diag.candidates, rsa_diag.pairs,
           public_bytes, private_bytes);
    return 0;
}
