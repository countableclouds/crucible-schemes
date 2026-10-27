/* RSA research release 4, including its bounded Pocklington sampler and full
 * private-certificate validation. This is not standardized RSA-KEM, and no
 * constant-time claim is made. See docs/PRIVATE-KEY-ENCODINGS.md for the codec. */
#define _POSIX_C_SOURCE 200809L
#include "ce_kem.h"
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

typedef struct { BIGNUM *value[16]; int bits[16], count; } Certificate;
typedef struct { int bits; size_t width, sk_bytes; const char *profile; } ResearchRSA;
typedef struct { unsigned remaining; double deadline; } Budget;

static double monotonic_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}
static int budget_ok(Budget *budget) {
    double now = monotonic_seconds();
    return now >= 0 && now < budget->deadline;
}
static int spend(Budget *budget) {
    if (!budget_ok(budget) || !budget->remaining) return 0;
    --budget->remaining; return 1;
}
static int trial_prime(unsigned long n) {
    if (n < 2 || n >= 65536) return 0;
    if (!(n & 1)) return n == 2;
    for (unsigned long d = 3; d * d <= n; d += 2) if (!(n % d)) return 0;
    return 1;
}
static void certificate_free(Certificate *c) {
    for (int i = 0; i < c->count; ++i) BN_clear_free(c->value[i]);
    memset(c, 0, sizeof(*c));
}
static int certificate_init(Certificate *c, int bits) {
    memset(c, 0, sizeof(*c));
    for (;;) {
        if (c->count >= 16) return 0;
        int i = c->count++; c->bits[i] = bits;
        if (!(c->value[i] = BN_new())) return 0;
        if (bits <= 16) return 1;
        bits = (bits + 1) / 2 + 1;
    }
}
static size_t certificate_size(int bits) {
    size_t result = 0;
    for (;;) { result += (size_t)(bits + 7) / 8; if (bits <= 16) break; bits = (bits + 1) / 2 + 1; }
    return result;
}

/* Exact certificate condition with R supplied by generation or recovered from
 * the encoding. The child has already been proved prime. */
static int proof(const BIGNUM *p, const BIGNUM *q, const BIGNUM *r, BN_CTX *ctx) {
    int ok = 0;
    BN_CTX_start(ctx);
    BIGNUM *v = BN_CTX_get(ctx), *exponent = BN_CTX_get(ctx), *two = BN_CTX_get(ctx);
    if (!two || !BN_set_word(two, 2) || BN_is_zero(r) || BN_is_negative(r) ||
        !BN_sqr(v, q, ctx) || BN_cmp(v, p) <= 0 ||
        !BN_copy(exponent, p) || !BN_sub_word(exponent, 1) ||
        !BN_mod_exp(v, two, exponent, p, ctx) || !BN_is_one(v) ||
        !BN_lshift1(exponent, r) || !BN_mod_exp(v, two, exponent, p, ctx) ||
        !BN_sub_word(v, 1) || !BN_gcd(v, v, p, ctx) || !BN_is_one(v)) goto end;
    ok = 1;
end:
    BN_CTX_end(ctx); return ok;
}

static int prove_prime(Certificate *c, int level, Budget *budget, BN_CTX *ctx) {
    int bits = c->bits[level], ok = 0;
    BIGNUM *p = c->value[level];
    BN_CTX_start(ctx);
    BIGNUM *range = BN_CTX_get(ctx), *r = BN_CTX_get(ctx), *step = BN_CTX_get(ctx);
    BIGNUM *minimum = BN_CTX_get(ctx), *maximum = BN_CTX_get(ctx), *tmp = BN_CTX_get(ctx);
    if (!tmp) goto end;
    if (bits <= 16) {
        if (!BN_one(range) || !BN_lshift(range, range, bits - 2)) goto end;
        for (;;) {
            if (!spend(budget) || !BN_priv_rand_range_ex(p, range, 0, ctx) ||
                !BN_lshift1(p, p) || !BN_set_bit(p, bits - 1) || !BN_set_bit(p, 0)) goto end;
            if (trial_prime(BN_get_word(p))) { ok = 1; goto end; }
        }
    }
    if (!prove_prime(c, level + 1, budget, ctx)) goto end;
    const BIGNUM *q = c->value[level + 1];
    if (!BN_lshift1(step, q) || !BN_one(tmp) || !BN_lshift(tmp, tmp, bits - 1) ||
        !BN_sub_word(tmp, 1) || !BN_add(tmp, tmp, step) || !BN_sub_word(tmp, 1) ||
        !BN_div(minimum, NULL, tmp, step, ctx) || !BN_one(tmp) ||
        !BN_lshift(tmp, tmp, bits) || !BN_sub_word(tmp, 2) ||
        !BN_div(maximum, NULL, tmp, step, ctx) || !BN_sub(range, maximum, minimum) ||
        !BN_add_word(range, 1) || BN_is_zero(range) || BN_is_negative(range)) goto end;
    for (;;) {
        if (!spend(budget) || !BN_priv_rand_range_ex(r, range, 0, ctx) ||
            !BN_add(r, r, minimum) || !BN_mul(p, step, r, ctx) || !BN_add_word(p, 1)) goto end;
        int small_factor = 0;
        for (unsigned long small = 3; small < 1000; small += 2) {
            if (trial_prime(small) && BN_mod_word(p, small) == 0) { small_factor = 1; break; }
        }
        if (!small_factor && proof(p, q, r, ctx)) { ok = 1; break; }
    }
end:
    BN_CTX_end(ctx); return ok;
}

static int sample_prime(Certificate *c, Budget *budget, BN_CTX *ctx) {
    for (;;) {
        if (!prove_prime(c, 0, budget, ctx)) return 0;
        /* 65537 is prime, so this equals gcd(65537,p-1)==1. */
        if (BN_mod_word(c->value[0], 65537) != 1) return 1;
    }
}
static int certificate_write(const Certificate *c, unsigned char **out) {
    for (int i = 0; i < c->count; ++i) {
        int width = (c->bits[i] + 7) / 8;
        if (BN_bn2binpad(c->value[i], *out, width) != width) return 0;
        *out += width;
    }
    return 1;
}
static int certificate_read(Certificate *c, const unsigned char **in, BN_CTX *ctx) {
    int ok = 0;
    BN_CTX_start(ctx);
    BIGNUM *numerator = BN_CTX_get(ctx), *denominator = BN_CTX_get(ctx), *r = BN_CTX_get(ctx), *rem = BN_CTX_get(ctx);
    if (!rem) goto end;
    for (int i = 0; i < c->count; ++i) {
        int width = (c->bits[i] + 7) / 8;
        if (!BN_bin2bn(*in, width, c->value[i]) || BN_num_bits(c->value[i]) != c->bits[i]) goto end;
        *in += width;
    }
    if (!trial_prime(BN_get_word(c->value[c->count - 1]))) goto end;
    for (int i = c->count - 2; i >= 0; --i) {
        if (!BN_copy(numerator, c->value[i]) || !BN_sub_word(numerator, 1) ||
            !BN_lshift1(denominator, c->value[i + 1]) || !BN_div(r, rem, numerator, denominator, ctx) ||
            !BN_is_zero(rem) || !proof(c->value[i], c->value[i + 1], r, ctx)) goto end;
    }
    ok = 1;
end:
    BN_CTX_end(ctx); return ok;
}

int ce_open(const ce_config *config, void **state) {
    const char *text = ce_param(config, "modulus_bits"), *profile = ce_param(config, "transcript_profile");
    char *end = NULL; long bits = text ? strtol(text, &end, 10) : 0;
    if (!text || *end || bits < 32 || bits > 3072 || !profile) return CE_ERROR;
    size_t width = (size_t)(bits + 7) / 8;
    size_t sk_bytes = width + certificate_size((int)(bits + 1) / 2) + certificate_size((int)bits / 2);
    if (config->capacities[0] != width + 3 || config->capacities[1] != sk_bytes ||
        config->capacities[2] != width || config->capacities[3] != 32 ||
        !OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return CE_ERROR;
    ResearchRSA *s = calloc(1, sizeof(*s));
    if (!s) return CE_ERROR;
    s->bits = (int)bits; s->width = width; s->sk_bytes = sk_bytes; s->profile = profile;
    *state = s; return CE_OK;
}
void ce_close(void *state) { free(state); }

static int frame(EVP_MD_CTX *h, const unsigned char *data, size_t n) {
    if (n > UINT32_MAX) return 0;
    unsigned char size[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n};
    return EVP_DigestUpdate(h, size, 4) && EVP_DigestUpdate(h, data, n);
}
static int kdf(ResearchRSA *s, const unsigned char *pk, const unsigned char *ct, const BIGNUM *z, unsigned char *ss) {
    static const unsigned char domain[] = "crucible/rsa-kem/v4/shared-secret\0";
    unsigned char secret[384]; unsigned int written = 0;
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    int ok = h && BN_bn2binpad(z, secret, (int)s->width) == (int)s->width &&
        EVP_DigestInit_ex(h, EVP_sha256(), NULL) && EVP_DigestUpdate(h, domain, sizeof(domain) - 1) &&
        frame(h, (const unsigned char *)s->profile, strlen(s->profile)) && frame(h, pk, s->width) &&
        frame(h, pk + s->width, 3) && frame(h, ct, s->width) && frame(h, secret, s->width) &&
        EVP_DigestFinal_ex(h, ss, &written) && written == 32;
    OPENSSL_cleanse(secret, sizeof(secret)); EVP_MD_CTX_free(h); return ok;
}

int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    ResearchRSA *s = state; int rc = CE_ERROR;
    Certificate p = {0}, q = {0}; BN_CTX *ctx = BN_CTX_secure_new();
    if (pk->capacity < s->width + 3 || sk->capacity < s->sk_bytes) { rc = CE_CAPACITY; goto end; }
    if (!ctx || !certificate_init(&p, (s->bits + 1) / 2) || !certificate_init(&q, s->bits / 2)) goto end;
    BN_CTX_start(ctx);
    BIGNUM *n = BN_CTX_get(ctx), *phi = BN_CTX_get(ctx), *a = BN_CTX_get(ctx), *b = BN_CTX_get(ctx);
    BIGNUM *d = BN_CTX_get(ctx), *e = BN_CTX_get(ctx);
    double start = monotonic_seconds(); Budget budget = {131072, start + 5.0};
    if (!e || start < 0 || !BN_set_word(e, 65537)) goto context_end;
    for (int pair = 0; pair < 64; ++pair) {
        if (!sample_prime(&p, &budget, ctx) || !sample_prime(&q, &budget, ctx) ||
            !BN_mul(n, p.value[0], q.value[0], ctx)) goto context_end;
        if (BN_cmp(p.value[0], q.value[0]) == 0 || BN_num_bits(n) != s->bits) continue;
        if (!BN_copy(a, p.value[0]) || !BN_copy(b, q.value[0]) || !BN_sub_word(a, 1) || !BN_sub_word(b, 1) ||
            !BN_mul(phi, a, b, ctx) || !BN_mod_inverse(d, e, phi, ctx) || !budget_ok(&budget)) goto context_end;
        unsigned char *cursor = sk->data + s->width;
        if (BN_bn2binpad(n, pk->data, (int)s->width) != (int)s->width ||
            BN_bn2binpad(d, sk->data, (int)s->width) != (int)s->width ||
            !certificate_write(&p, &cursor) || !certificate_write(&q, &cursor)) goto context_end;
        pk->data[s->width] = 1; pk->data[s->width + 1] = 0; pk->data[s->width + 2] = 1;
        pk->length = s->width + 3; sk->length = s->sk_bytes; rc = CE_OK; break;
    }
context_end:
    BN_CTX_end(ctx);
end:
    certificate_free(&p); certificate_free(&q); BN_CTX_free(ctx); return rc;
}

int rsa_encapsulate_fixed(void *state, ce_input pk, ce_input fixed_z, ce_buffer *ct, ce_buffer *ss) {
    ResearchRSA *s = state; int rc = CE_ERROR;
    BN_CTX *ctx = BN_CTX_secure_new();
    if (ct->capacity < s->width || ss->capacity < 32) { rc = CE_CAPACITY; goto end; }
    if (!ctx) goto end;
    BN_CTX_start(ctx);
    BIGNUM *n = BN_CTX_get(ctx), *e = BN_CTX_get(ctx), *z = BN_CTX_get(ctx), *cipher = BN_CTX_get(ctx);
    if (!cipher || !BN_set_word(e, 65537)) goto context_end;
    if (pk.length != s->width + 3 || pk.data[s->width] != 1 || pk.data[s->width + 1] != 0 || pk.data[s->width + 2] != 1 ||
        !BN_bin2bn(pk.data, (int)s->width, n) || BN_num_bits(n) != s->bits || !BN_is_odd(n)) { rc = CE_REJECT; goto context_end; }
    if (fixed_z.data) {
        if (fixed_z.length != s->width || !BN_bin2bn(fixed_z.data, (int)s->width, z) || BN_cmp(z, n) >= 0) { rc = CE_REJECT; goto context_end; }
    } else if (!BN_priv_rand_range_ex(z, n, 0, ctx)) goto context_end;
    if (!BN_mod_exp(cipher, z, e, n, ctx) || BN_bn2binpad(cipher, ct->data, (int)s->width) != (int)s->width ||
        !kdf(s, pk.data, ct->data, z, ss->data)) goto context_end;
    ct->length = s->width; ss->length = 32; rc = CE_OK;
context_end:
    BN_CTX_end(ctx);
end:
    BN_CTX_free(ctx); return rc;
}
int ce_encapsulate(void *s, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    return rsa_encapsulate_fixed(s, pk, (ce_input){NULL, 0}, ct, ss);
}

int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    ResearchRSA *s = state; int rc = CE_ERROR;
    Certificate p = {0}, q = {0}; BN_CTX *ctx = BN_CTX_secure_new(); unsigned char pk[387];
    if (ss->capacity < 32) { rc = CE_CAPACITY; goto end; }
    if (sk.length != s->sk_bytes || ct.length != s->width) { rc = CE_REJECT; goto end; }
    if (!ctx || !certificate_init(&p, (s->bits + 1) / 2) || !certificate_init(&q, s->bits / 2)) goto end;
    BN_CTX_start(ctx);
    BIGNUM *n = BN_CTX_get(ctx), *phi = BN_CTX_get(ctx), *a = BN_CTX_get(ctx), *b = BN_CTX_get(ctx);
    BIGNUM *d = BN_CTX_get(ctx), *cipher = BN_CTX_get(ctx), *z = BN_CTX_get(ctx);
    if (!z) goto context_end;
    const unsigned char *cursor = sk.data + s->width;
    if (!BN_bin2bn(sk.data, (int)s->width, d) || !certificate_read(&p, &cursor, ctx) || !certificate_read(&q, &cursor, ctx) ||
        BN_cmp(p.value[0], q.value[0]) == 0) { rc = CE_REJECT; goto context_end; }
    if (!BN_mul(n, p.value[0], q.value[0], ctx) || !BN_copy(a, p.value[0]) || !BN_copy(b, q.value[0]) ||
        !BN_sub_word(a, 1) || !BN_sub_word(b, 1) || !BN_mul(phi, a, b, ctx) ||
        !BN_copy(a, d) || !BN_mul_word(a, 65537) || !BN_mod(a, a, phi, ctx)) goto context_end;
    if (BN_num_bits(n) != s->bits || BN_is_zero(d) || BN_cmp(d, phi) >= 0 || !BN_is_one(a) ||
        !BN_bin2bn(ct.data, (int)s->width, cipher) || BN_cmp(cipher, n) >= 0) { rc = CE_REJECT; goto context_end; }
    if (!BN_mod_exp(z, cipher, d, n, ctx) || BN_bn2binpad(n, pk, (int)s->width) != (int)s->width) goto context_end;
    pk[s->width] = 1; pk[s->width + 1] = 0; pk[s->width + 2] = 1;
    if (!kdf(s, pk, ct.data, z, ss->data)) goto context_end;
    ss->length = 32; rc = CE_OK;
context_end:
    BN_CTX_end(ctx);
end:
    OPENSSL_cleanse(pk, sizeof(pk)); certificate_free(&p); certificate_free(&q); BN_CTX_free(ctx); return rc;
}
int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
