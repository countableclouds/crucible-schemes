/* One configuration per worker, as in the archived native process. */
#include "sntrup_research_core.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
static int active_p, active_q, active_w, active_pk, active_rounded;
#include "ntru_configurations.h"

void crucible_ntru_randombytes(unsigned char *out, unsigned long long size) {
    if (size > INT_MAX || RAND_priv_bytes(out, (int)size) != 1) abort();
}
#include "ntru_tier_kem.c"

int ntru_configure(const char *id, const size_t sizes[4]) {
    for (size_t i = 0; i < sizeof(configurations) / sizeof(configurations[0]); ++i) {
        if (strcmp(id, configurations[i].id)) continue;
        active_p = configurations[i].values[0]; active_q = configurations[i].values[1];
        active_w = configurations[i].values[2]; active_pk = configurations[i].values[3];
        active_rounded = configurations[i].values[4];
        return sizes[0] == (size_t)PublicKeys_bytes &&
            sizes[1] == (size_t)(SecretKeys_bytes + PublicKeys_bytes + Inputs_bytes + 32) &&
            sizes[2] == (size_t)(Ciphertexts_bytes + Confirm_bytes) && sizes[3] == 32 &&
            OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
    }
    return 0;
}

void ntru_keygen(unsigned char *pk, unsigned char *sk) { KEM_KeyGen(pk, sk); }
void ntru_encapsulate(unsigned char *ct, unsigned char *ss, const unsigned char *pk) { Encap(ct, ss, pk); }
void ntru_decapsulate(unsigned char *ss, const unsigned char *ct, const unsigned char *sk) { Decap(ss, ct, sk); }

int ntru_hide_fixed(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *input, size_t size) {
    if (size != (size_t)Small_bytes) return 0;
    small r[p]; unsigned char encoded[Inputs_bytes], cache[32]; int weight = 0;
    Small_decode(r, input);
    for (int i = 0; i < p; ++i) { if (r[i] < -1 || r[i] > 1) return 0; weight += r[i] != 0; }
    if (weight != w) return 0;
    Hash_prefix(cache, 4, pk, PublicKeys_bytes); Hide(ct, encoded, r, pk, cache); HashSession(ss, 1, encoded, ct);
    OPENSSL_cleanse(r, sizeof(r)); return 1;
}

void ntru_sample_short(unsigned char *out) {
    small r[p]; Short_random(r); Small_encode(out, r); OPENSSL_cleanse(r, sizeof(r));
}
