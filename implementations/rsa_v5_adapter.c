/* Native port of the frozen RSA-KEM v5 candidate. Both declared generation
 * paths, all 96 small-path MR rounds, limits, encodings and KDF3 are retained.
 * The evaluation private codec is d || p || q at their declared widths.
 * This is a research implementation; no side-channel assurance is claimed. */
#define _POSIX_C_SOURCE 200809L
#include "ce_kem.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdlib.h>
#include <time.h>

typedef struct {
    int bits, pbits, qbits;
    size_t width, pw, qw, sk_bytes;
    unsigned primes[168], prime_count;
} RSA5;
typedef struct { unsigned remaining; double deadline; } Budget;

static double seconds(void) {
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) ? -1.0 :
        (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}
static int budget_ok(const Budget *b) {
    double now = seconds();
    return now >= 0 && now < b->deadline;
}
static int spend(Budget *b) {
    if (!budget_ok(b) || !b->remaining) return 0;
    --b->remaining;
    return 1;
}
static int small_prime(unsigned n) {
    if (n < 2) return 0;
    for (unsigned d = 2; d * d <= n; ++d) if (n % d == 0) return 0;
    return 1;
}

/* -1: operational failure; 0: composite; 1: passes the exact reference screen.
 * Do not substitute BN_check_prime: its round policy is a different algorithm. */
static int probable_prime(const RSA5 *s, const BIGNUM *n, Budget *b, BN_CTX *ctx) {
    if (BN_is_negative(n) || BN_is_zero(n) || BN_is_one(n)) return 0;
    if (BN_is_word(n, 2)) return 1;
    if (!BN_is_odd(n)) return 0;
    for (unsigned i = 0; i < s->prime_count; ++i) {
        if (BN_is_word(n, s->primes[i])) return 1;
        BN_ULONG rem = BN_mod_word(n, s->primes[i]);
        if (rem == (BN_ULONG)-1) return -1;
        if (!rem) return 0;
    }
    int result = -1, twos = 0;
    BN_CTX_start(ctx);
    BIGNUM *nm1 = BN_CTX_get(ctx), *range = BN_CTX_get(ctx), *d = BN_CTX_get(ctx);
    BIGNUM *a = BN_CTX_get(ctx), *x = BN_CTX_get(ctx);
    if (!x || !BN_copy(nm1, n) || !BN_sub_word(nm1, 1) || !BN_copy(d, nm1) ||
        !BN_copy(range, n) || !BN_sub_word(range, 3)) goto end;
    while (!BN_is_odd(d)) {
        if (!BN_rshift1(d, d)) goto end;
        ++twos;
    }
    int exact = BN_num_bits(n) <= 32;
    const unsigned bases[3] = {2, 7, 61};
    for (int i = 0; i < (exact ? 3 : 96); ++i) {
        if (!budget_ok(b)) goto end;
        if (exact) {
            if (!BN_set_word(a, bases[i]) || !BN_nnmod(a, a, n, ctx)) goto end;
            if (BN_is_zero(a)) continue;
        } else if (!BN_priv_rand_range_ex(a, range, 0, ctx) || !BN_add_word(a, 2)) goto end;
        if (!BN_mod_exp(x, a, d, n, ctx)) goto end;
        if (BN_is_one(x) || BN_cmp(x, nm1) == 0) continue;
        int passed = 0;
        for (int j = 1; j < twos; ++j) {
            if (!BN_mod_sqr(x, x, n, ctx)) goto end;
            if (BN_cmp(x, nm1) == 0) { passed = 1; break; }
        }
        if (!passed) { result = 0; goto end; }
    }
    result = 1;
end:
    BN_CTX_end(ctx);
    return result;
}

static int sample_prime(const RSA5 *s, BIGNUM *p, int bits, Budget *b, BN_CTX *ctx) {
    for (;;) {
        if (!spend(b) || !BN_priv_rand_ex(p, bits, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ODD, 0, ctx)) return 0;
        BN_ULONG rem = BN_mod_word(p, 65537);
        if (rem == (BN_ULONG)-1) return 0;
        if (rem == 1) continue;
        int result = probable_prime(s, p, b, ctx);
        if (result < 0) return 0;
        if (result) return 1;
    }
}

int ce_open(const ce_config *config, void **state) {
    const char *text = ce_param(config, "modulus_bits");
    char *end = NULL;
    long bits = text ? strtol(text, &end, 10) : 0;
    if (!text || *end || bits < 32 || bits > 3072 || (bits >= 1024 && bits % 2)) return CE_ERROR;
    RSA5 *s = calloc(1, sizeof(*s));
    if (!s) return CE_ERROR;
    s->bits = (int)bits; s->pbits = (s->bits + 1) / 2; s->qbits = s->bits / 2;
    s->width = (size_t)(bits + 7) / 8;
    s->pw = (size_t)(s->pbits + 7) / 8; s->qw = (size_t)(s->qbits + 7) / 8;
    s->sk_bytes = s->width + s->pw + s->qw;
    if (config->capacities[0] != s->width + 3 || config->capacities[1] != s->sk_bytes ||
        config->capacities[2] != s->width || config->capacities[3] != 32 ||
        !OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) { free(s); return CE_ERROR; }
    for (unsigned p = 3; p < 1000; p += 2)
        if (small_prime(p)) s->primes[s->prime_count++] = p;
    *state = s;
    return CE_OK;
}
void ce_close(void *state) { free(state); }

static int lcm_factors(BIGNUM *lcm, const BIGNUM *p, const BIGNUM *q, BN_CTX *ctx) {
    int ok = 0;
    BN_CTX_start(ctx);
    BIGNUM *pm1 = BN_CTX_get(ctx), *qm1 = BN_CTX_get(ctx), *gcd = BN_CTX_get(ctx);
    if (gcd && BN_copy(pm1, p) && BN_copy(qm1, q) && BN_sub_word(pm1, 1) &&
        BN_sub_word(qm1, 1) && BN_gcd(gcd, pm1, qm1, ctx) &&
        BN_div(lcm, NULL, pm1, gcd, ctx) && BN_mul(lcm, lcm, qm1, ctx)) ok = 1;
    BN_CTX_end(ctx);
    return ok;
}

static int valid_private(const RSA5 *s, const BIGNUM *p, const BIGNUM *q,
                         const BIGNUM *d, BIGNUM *n, BN_CTX *ctx) {
    if (BN_num_bits(p) != s->pbits || BN_num_bits(q) != s->qbits ||
        !BN_is_odd(p) || !BN_is_odd(q) || BN_cmp(p, q) == 0 ||
        BN_is_negative(d) || BN_is_zero(d)) return 0;
    int ok = 0;
    BN_CTX_start(ctx);
    BIGNUM *lcm = BN_CTX_get(ctx), *check = BN_CTX_get(ctx);
    if (check && BN_mul(n, p, q, ctx) && BN_num_bits(n) == s->bits && BN_cmp(d, n) < 0 &&
        lcm_factors(lcm, p, q, ctx) && BN_copy(check, d) && BN_mul_word(check, 65537) &&
        BN_nnmod(check, check, lcm, ctx) && BN_is_one(check)) ok = 1;
    BN_CTX_end(ctx);
    return ok;
}

int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    RSA5 *s = state;
    if (pk->capacity < s->width + 3 || sk->capacity < s->sk_bytes) return CE_CAPACITY;
    int rc = CE_ERROR;
    double start = seconds(); Budget budget = {131072, start + 5.0};
    BN_CTX *ctx = BN_CTX_secure_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *d = BN_new(), *n = BN_new();
    EVP_PKEY_CTX *keyctx = NULL; EVP_PKEY *key = NULL;
    if (start < 0 || !ctx || !p || !q || !d || !n) goto end;
    if (s->bits >= 1024) {
        keyctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (!keyctx || EVP_PKEY_keygen_init(keyctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(keyctx, s->bits) <= 0 ||
            EVP_PKEY_generate(keyctx, &key) <= 0 ||
            !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR1, &p) ||
            !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR2, &q) ||
            !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_D, &d)) goto end;
        /* Default RSA public exponent is explicitly checked below. */
        BIGNUM *e = NULL;
        int exponent_ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e) && BN_is_word(e, 65537);
        BN_free(e);
        if (!exponent_ok) goto end;
    } else {
        int found = 0;
        for (int pair = 0; pair < 64; ++pair) {
            if (!sample_prime(s, p, s->pbits, &budget, ctx) ||
                !sample_prime(s, q, s->qbits, &budget, ctx) || !BN_mul(n, p, q, ctx)) goto end;
            if (BN_cmp(p, q) != 0 && BN_num_bits(n) == s->bits) { found = 1; break; }
        }
        if (!found) goto end;
        BN_CTX_start(ctx);
        BIGNUM *lcm = BN_CTX_get(ctx), *e = BN_CTX_get(ctx);
        int inverse_ok = e && lcm_factors(lcm, p, q, ctx) && BN_set_word(e, 65537) && BN_mod_inverse(d, e, lcm, ctx);
        BN_CTX_end(ctx);
        if (!inverse_ok) goto end;
    }
    if (!budget_ok(&budget) || !valid_private(s, p, q, d, n, ctx) ||
        BN_bn2binpad(n, pk->data, (int)s->width) != (int)s->width ||
        BN_bn2binpad(d, sk->data, (int)s->width) != (int)s->width ||
        BN_bn2binpad(p, sk->data + s->width, (int)s->pw) != (int)s->pw ||
        BN_bn2binpad(q, sk->data + s->width + s->pw, (int)s->qw) != (int)s->qw) goto end;
    memcpy(pk->data + s->width, "\x01\x00\x01", 3);
    pk->length = s->width + 3; sk->length = s->sk_bytes; rc = CE_OK;
end:
    BN_clear_free(p); BN_clear_free(q); BN_clear_free(d); BN_free(n);
    BN_CTX_free(ctx); EVP_PKEY_free(key); EVP_PKEY_CTX_free(keyctx);
    return rc;
}

static int kdf3(const RSA5 *s, const BIGNUM *z, unsigned char *secret) {
    unsigned char encoded[384]; unsigned int length = 0;
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    int ok = h && BN_bn2binpad(z, encoded, (int)s->width) == (int)s->width &&
        EVP_DigestInit_ex(h, EVP_sha256(), NULL) && EVP_DigestUpdate(h, "\0\0\0\1", 4) &&
        EVP_DigestUpdate(h, encoded, s->width) && EVP_DigestFinal_ex(h, secret, &length) && length == 32;
    OPENSSL_cleanse(encoded, sizeof(encoded)); EVP_MD_CTX_free(h);
    return ok;
}

int rsa_v5_encapsulate_fixed(void *state, ce_input pk, ce_input fixed_z, ce_buffer *ct, ce_buffer *ss) {
    RSA5 *s = state;
    if (ct->capacity < s->width || ss->capacity < 32) return CE_CAPACITY;
    if (pk.length != s->width + 3 || memcmp(pk.data + s->width, "\x01\x00\x01", 3)) return CE_REJECT;
    int rc = CE_ERROR;
    BN_CTX *ctx = BN_CTX_secure_new();
    if (!ctx) return rc;
    BN_CTX_start(ctx);
    BIGNUM *n = BN_CTX_get(ctx), *e = BN_CTX_get(ctx), *z = BN_CTX_get(ctx), *cipher = BN_CTX_get(ctx);
    if (!cipher || !BN_bin2bn(pk.data, (int)s->width, n) || !BN_set_word(e, 65537)) goto end;
    if (BN_num_bits(n) != s->bits || !BN_is_odd(n)) { rc = CE_REJECT; goto end; }
    if (fixed_z.data) {
        if (fixed_z.length != s->width || !BN_bin2bn(fixed_z.data, (int)s->width, z) || BN_cmp(z, n) >= 0) {
            rc = CE_REJECT; goto end;
        }
    } else if (!BN_priv_rand_range_ex(z, n, 0, ctx)) goto end;
    if (!BN_mod_exp(cipher, z, e, n, ctx) ||
        BN_bn2binpad(cipher, ct->data, (int)s->width) != (int)s->width || !kdf3(s, z, ss->data)) goto end;
    ct->length = s->width; ss->length = 32; rc = CE_OK;
end:
    BN_CTX_end(ctx); BN_CTX_free(ctx);
    return rc;
}
int ce_encapsulate(void *state, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    return rsa_v5_encapsulate_fixed(state, pk, (ce_input){NULL, 0}, ct, ss);
}

int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    RSA5 *s = state;
    if (ss->capacity < 32) return CE_CAPACITY;
    if (sk.length != s->sk_bytes || ct.length != s->width) return CE_REJECT;
    int rc = CE_ERROR;
    BN_CTX *ctx = BN_CTX_secure_new();
    if (!ctx) return rc;
    BN_CTX_start(ctx);
    BIGNUM *p = BN_CTX_get(ctx), *q = BN_CTX_get(ctx), *d = BN_CTX_get(ctx), *n = BN_CTX_get(ctx);
    BIGNUM *cipher = BN_CTX_get(ctx), *z = BN_CTX_get(ctx);
    if (!z || !BN_bin2bn(sk.data, (int)s->width, d) ||
        !BN_bin2bn(sk.data + s->width, (int)s->pw, p) ||
        !BN_bin2bn(sk.data + s->width + s->pw, (int)s->qw, q) ||
        !BN_bin2bn(ct.data, (int)s->width, cipher)) goto end;
    if (!valid_private(s, p, q, d, n, ctx) || BN_cmp(cipher, n) >= 0) { rc = CE_REJECT; goto end; }
    if (!BN_mod_exp(z, cipher, d, n, ctx) || !kdf3(s, z, ss->data)) goto end;
    ss->length = 32; rc = CE_OK;
end:
    BN_CTX_end(ctx); BN_CTX_free(ctx);
    return rc;
}

int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }

#ifdef RSA_V5_TESTING
int rsa_v5_test_prime(void *state, ce_input encoded) {
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *n = BN_bin2bn(encoded.data, (int)encoded.length, NULL);
    Budget budget = {131072, seconds() + 5.0};
    int result = ctx && n ? probable_prime(state, n, &budget, ctx) : -1;
    BN_free(n); BN_CTX_free(ctx);
    return result;
}
#endif
