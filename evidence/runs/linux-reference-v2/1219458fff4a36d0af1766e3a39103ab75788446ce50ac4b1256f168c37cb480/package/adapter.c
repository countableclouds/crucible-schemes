/* Exact custom-curve research KEM, not RFC9180. Public curve proofs are checked
 * by the separate reference conformance run. No constant-time audit is claimed.
 * Private encoding: frozen curve code byte || fixed-width big-endian scalar.
 */
#include "ce_kem.h"
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    EC_GROUP *group;
    BIGNUM *p, *q, *range;
    const char *profile, *domain_parameters;
    size_t width, scalar_width;
    unsigned char curve_code;
} ResearchEC;

static void release(ResearchEC *s) {
    if (!s) return;
    EC_GROUP_free(s->group); BN_free(s->p); BN_free(s->q);
    BN_free(s->range); free(s);
}

static int decimal(BIGNUM **out, const ce_config *c, const char *name) {
    const char *text = ce_param(c, name);
    return text && BN_dec2bn(out, text) == (int)strlen(text) && !BN_is_negative(*out);
}

int ce_open(const ce_config *config, void **state) {
    ResearchEC *s = calloc(1, sizeof(*s));
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *a = NULL, *b = NULL, *gx = NULL, *gy = NULL;
    EC_POINT *generator = NULL;
    int ok = 0;
    if (!s || !ctx) goto end;
    s->profile = ce_param(config, "transcript_profile");
    s->domain_parameters = ce_param(config, "domain_parameters");
    const char *code = ce_param(config, "curve_code");
    char *tail = NULL;
    long curve_code = code ? strtol(code, &tail, 10) : 0;
    if (!code || *tail || curve_code < 1 || curve_code > 50 || !s->profile || !s->domain_parameters) goto end;
    s->curve_code = (unsigned char)curve_code;
    if (!decimal(&s->p, config, "p") || !decimal(&s->q, config, "q") ||
        !decimal(&a, config, "a") || !decimal(&b, config, "b") ||
        !decimal(&gx, config, "g_x") || !decimal(&gy, config, "g_y") ||
        BN_num_bits(s->p) > 300 || BN_cmp(s->q, BN_value_one()) <= 0) goto end;
    s->range = BN_dup(s->q);
    if (!s->range || !BN_sub_word(s->range, 1)) goto end;
    s->width = (size_t)BN_num_bytes(s->p) + 1;
    s->scalar_width = (size_t)BN_num_bytes(s->range);
    if (config->capacities[0] != s->width || config->capacities[1] != s->scalar_width + 1 ||
        config->capacities[2] != s->width || config->capacities[3] != 32) goto end;
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) goto end;
    s->group = EC_GROUP_new_curve_GFp(s->p, a, b, ctx);
    if (!s->group || !(generator = EC_POINT_new(s->group)) ||
        !EC_POINT_set_affine_coordinates(s->group, generator, gx, gy, ctx) ||
        !EC_GROUP_set_generator(s->group, generator, s->q, BN_value_one()) ||
        !EC_GROUP_check(s->group, ctx)) goto end;
    *state = s; ok = 1;
end:
    EC_POINT_free(generator); BN_free(a); BN_free(b); BN_free(gx); BN_free(gy); BN_CTX_free(ctx);
    if (!ok) release(s);
    return ok ? CE_OK : CE_ERROR;
}

void ce_close(void *state) { release(state); }

static int encode(ResearchEC *s, const EC_POINT *point, unsigned char *out, BN_CTX *ctx) {
    return !EC_POINT_is_at_infinity(s->group, point) &&
        EC_POINT_point2oct(s->group, point, POINT_CONVERSION_COMPRESSED, out, s->width, ctx) == s->width;
}

static int decode(ResearchEC *s, ce_input in, EC_POINT *point, BN_CTX *ctx) {
    if (in.length != s->width || (in.data[0] != 2 && in.data[0] != 3)) return 0;
    BIGNUM *x = BN_bin2bn(in.data + 1, (int)in.length - 1, NULL);
    unsigned char canonical[39];
    int ok = x && BN_cmp(x, s->p) < 0 &&
        EC_POINT_oct2point(s->group, point, in.data, in.length, ctx) &&
        EC_POINT_is_on_curve(s->group, point, ctx) == 1 && encode(s, point, canonical, ctx) &&
        CRYPTO_memcmp(canonical, in.data, in.length) == 0;
    BN_free(x); return ok;
}

static int scalar(ResearchEC *s, ce_input in, BIGNUM *x) {
    return in.length == s->scalar_width + 1 && in.data[0] == s->curve_code &&
        BN_bin2bn(in.data + 1, (int)s->scalar_width, x) && !BN_is_zero(x) && BN_cmp(x, s->q) < 0;
}

static int frame(EVP_MD_CTX *h, const unsigned char *data, size_t n) {
    if (n > UINT32_MAX) return 0;
    unsigned char length[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16),
                               (unsigned char)(n >> 8), (unsigned char)n};
    return EVP_DigestUpdate(h, length, 4) && EVP_DigestUpdate(h, data, n);
}

static int kdf(ResearchEC *s, const unsigned char *pk, const unsigned char *ct,
               const EC_POINT *point, unsigned char *ss, BN_CTX *ctx) {
    static const unsigned char domain[] = "crucible/ec-compressed-v2/shared-secret\0";
    unsigned char shared[39]; unsigned int length = 0;
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    int ok = h && encode(s, point, shared, ctx) && EVP_DigestInit_ex(h, EVP_sha256(), NULL) &&
        EVP_DigestUpdate(h, domain, sizeof(domain) - 1) &&
        frame(h, (const unsigned char *)s->profile, strlen(s->profile)) &&
        frame(h, (const unsigned char *)s->domain_parameters, strlen(s->domain_parameters)) &&
        frame(h, pk, s->width) && frame(h, ct, s->width) && frame(h, shared, s->width) &&
        EVP_DigestFinal_ex(h, ss, &length) && length == 32;
    OPENSSL_cleanse(shared, sizeof(shared)); EVP_MD_CTX_free(h); return ok;
}

/* Fixed helpers belong to a separate conformance process; timed operations use
 * fresh uniform scalars from OpenSSL's cryptographic random generator. */
int ec_keygen_fixed(void *state, ce_input fixed, ce_buffer *pk, ce_buffer *sk) {
    ResearchEC *s = state; int rc = CE_ERROR;
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *x = BN_new(); EC_POINT *public = EC_POINT_new(s->group);
    if (pk->capacity < s->width || sk->capacity < s->scalar_width + 1) { rc = CE_CAPACITY; goto end; }
    if (!ctx || !x || !public) goto end;
    if (fixed.data) { if (!scalar(s, fixed, x)) { rc = CE_REJECT; goto end; } }
    else if (!BN_priv_rand_range_ex(x, s->range, 0, ctx) || !BN_add_word(x, 1)) goto end;
    if (!EC_POINT_mul(s->group, public, x, NULL, NULL, ctx) || !encode(s, public, pk->data, ctx) ||
        BN_bn2binpad(x, sk->data + 1, (int)s->scalar_width) != (int)s->scalar_width) goto end;
    sk->data[0] = s->curve_code; pk->length = s->width; sk->length = s->scalar_width + 1; rc = CE_OK;
end:
    BN_clear_free(x); EC_POINT_clear_free(public); BN_CTX_free(ctx); return rc;
}

int ce_keygen(void *s, ce_buffer *pk, ce_buffer *sk) { return ec_keygen_fixed(s, (ce_input){NULL, 0}, pk, sk); }

int ec_encapsulate_fixed(void *state, ce_input pk, ce_input fixed, ce_buffer *ct, ce_buffer *ss) {
    ResearchEC *s = state; int rc = CE_ERROR;
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *r = BN_new();
    EC_POINT *public = EC_POINT_new(s->group), *cipher = EC_POINT_new(s->group), *shared = EC_POINT_new(s->group);
    if (ct->capacity < s->width || ss->capacity < 32) { rc = CE_CAPACITY; goto end; }
    if (!ctx || !r || !public || !cipher || !shared) goto end;
    if (!decode(s, pk, public, ctx)) { rc = CE_REJECT; goto end; }
    if (fixed.data) { if (!scalar(s, fixed, r)) { rc = CE_REJECT; goto end; } }
    else if (!BN_priv_rand_range_ex(r, s->range, 0, ctx) || !BN_add_word(r, 1)) goto end;
    if (!EC_POINT_mul(s->group, cipher, r, NULL, NULL, ctx) ||
        !EC_POINT_mul(s->group, shared, NULL, public, r, ctx) || !encode(s, cipher, ct->data, ctx) ||
        !kdf(s, pk.data, ct->data, shared, ss->data, ctx)) goto end;
    ct->length = s->width; ss->length = 32; rc = CE_OK;
end:
    BN_clear_free(r); EC_POINT_free(public); EC_POINT_free(cipher); EC_POINT_clear_free(shared); BN_CTX_free(ctx); return rc;
}

int ce_encapsulate(void *s, ce_input pk, ce_buffer *ct, ce_buffer *ss) { return ec_encapsulate_fixed(s, pk, (ce_input){NULL, 0}, ct, ss); }

int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    ResearchEC *s = state; int rc = CE_ERROR; unsigned char pk[39];
    BN_CTX *ctx = BN_CTX_new(); BIGNUM *x = BN_new();
    EC_POINT *public = EC_POINT_new(s->group), *cipher = EC_POINT_new(s->group), *shared = EC_POINT_new(s->group);
    if (ss->capacity < 32) { rc = CE_CAPACITY; goto end; }
    if (!ctx || !x || !public || !cipher || !shared) goto end;
    if (!scalar(s, sk, x) || !decode(s, ct, cipher, ctx)) { rc = CE_REJECT; goto end; }
    if (!EC_POINT_mul(s->group, public, x, NULL, NULL, ctx) || !encode(s, public, pk, ctx) ||
        !EC_POINT_mul(s->group, shared, NULL, cipher, x, ctx) || !kdf(s, pk, ct.data, shared, ss->data, ctx)) goto end;
    ss->length = 32; rc = CE_OK;
end:
    OPENSSL_cleanse(pk, sizeof(pk)); BN_clear_free(x); EC_POINT_free(public); EC_POINT_free(cipher);
    EC_POINT_clear_free(shared); BN_CTX_free(ctx); return rc;
}

int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
