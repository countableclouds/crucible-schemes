/* Portable C implementation of the preserved module_compressed_v4_core.py.
 * Rank 2, eta1=3, eta2=2, du=10, dv=4; n=8,16,32,64,128,256.
 * No constant-time or production-readiness claim is made for this reference port.
 */
#include "ce_kem.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdlib.h>

typedef uint16_t F;
typedef struct { int n; F *zetas, *gammas; size_t pk, sk, ct; } Module;
enum { Q = 3329 };

static F mod(int64_t x) { int64_t r = x % Q; return (F)(r < 0 ? r + Q : r); }
static F power(F a, unsigned b) {
    F result = 1;
    for (; b; b >>= 1, a = mod((int64_t)a * a)) if (b & 1) result = mod((int64_t)result * a);
    return result;
}
static unsigned reverse(unsigned x, unsigned bits) {
    unsigned r = 0;
    while (bits--) { r = 2 * r + (x & 1); x >>= 1; }
    return r;
}
int ce_open(const ce_config *config, void **state) {
    const char *text = ce_param(config, "n"), *rank = ce_param(config, "rank");
    if (!text || !rank || strcmp(rank, "2")) return CE_ERROR;
    char *end = NULL; long n = strtol(text, &end, 10);
    if (*end || n < 8 || n > 256 || (n & (n - 1))) return CE_ERROR;
    Module *s = calloc(1, sizeof(*s)); if (!s) return CE_ERROR;
    s->n = (int)n; s->pk = 3 * n + 32; s->sk = 6 * n + 96; s->ct = 3 * n;
    if (config->capacities[0] != s->pk || config->capacities[1] != s->sk ||
        config->capacities[2] != s->ct || config->capacities[3] != 32) { free(s); return CE_ERROR; }
    s->zetas = calloc((size_t)n, sizeof(F));
    if (!s->zetas) { free(s); return CE_ERROR; }
    s->gammas = s->zetas + n / 2;
    unsigned bits = 0; for (long x = n / 2; x > 1; x >>= 1) ++bits;
    F root = power(17, (unsigned)(256 / n));
    for (unsigned i = 0; i < (unsigned)n / 2; ++i) {
        s->zetas[i] = power(root, reverse(i, bits));
        s->gammas[i] = power(root, 2 * reverse(i, bits) + 1);
    }
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) { free(s->zetas); free(s); return CE_ERROR; }
    *state = s; return CE_OK;
}
void ce_close(void *state) { Module *s = state; if (s) { free(s->zetas); free(s); } }

static int hash(Module *s, const char *role, const EVP_MD *md, const unsigned char *in,
                size_t size, unsigned char *out, size_t outlen, int xof) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); int ok = 0; unsigned got = 0;
    if (!ctx || !EVP_DigestInit_ex(ctx, md, NULL)) goto end;
    if (s->n != 256) {
        static const unsigned char prefix[] = "Crucible/module-compressed-v4/";
        unsigned char params[8] = {0, (unsigned char)s->n, (unsigned char)(s->n >> 8), 2, 3, 2, 10, 4};
        if (!EVP_DigestUpdate(ctx, prefix, sizeof(prefix) - 1) || !EVP_DigestUpdate(ctx, role, strlen(role)) ||
            !EVP_DigestUpdate(ctx, params, sizeof(params))) goto end;
    }
    if (!EVP_DigestUpdate(ctx, in, size)) goto end;
    ok = xof ? EVP_DigestFinalXOF(ctx, out, outlen) : (EVP_DigestFinal_ex(ctx, out, &got) && got == outlen);
end:
    EVP_MD_CTX_free(ctx); return ok;
}

static void ntt(Module *s, F *a, int inverse) {
    int n = s->n, index = inverse ? n / 2 - 1 : 1;
    for (int len = inverse ? 2 : n / 2; inverse ? len <= n / 2 : len >= 2; len = inverse ? len * 2 : len / 2) {
        for (int start = 0; start < n; start += 2 * len) {
            F zeta = s->zetas[index]; index += inverse ? -1 : 1;
            for (int j = start; j < start + len; ++j) {
                F first = a[j], second = a[j + len];
                if (inverse) {
                    a[j] = mod((int)first + second);
                    a[j + len] = mod((int64_t)zeta * ((int)second - first));
                } else {
                    F term = mod((int64_t)zeta * second);
                    a[j] = mod((int)first + term); a[j + len] = mod((int)first - term);
                }
            }
        }
    }
    if (inverse) { F scale = power((F)(n / 2), Q - 2); for (int i = 0; i < n; ++i) a[i] = mod((int64_t)a[i] * scale); }
}

static void dot(Module *s, F *out, const F *a, const F *b, const F *c, const F *d) {
    for (int i = 0; i < s->n; i += 2) {
        F gamma = s->gammas[i / 2];
        out[i] = mod((int64_t)a[i] * c[i] + (int64_t)a[i + 1] * c[i + 1] * gamma +
                     (int64_t)b[i] * d[i] + (int64_t)b[i + 1] * d[i + 1] * gamma);
        out[i + 1] = mod((int64_t)a[i] * c[i + 1] + (int64_t)a[i + 1] * c[i] +
                         (int64_t)b[i] * d[i + 1] + (int64_t)b[i + 1] * d[i]);
    }
}

static void pack(unsigned char *out, const F *in, int n, int width) {
    uint32_t acc = 0; unsigned bits = 0; size_t offset = 0;
    for (int i = 0; i < n; ++i) {
        acc |= (uint32_t)(width == 12 ? in[i] % Q : in[i] & ((1u << width) - 1)) << bits;
        bits += (unsigned)width;
        while (bits >= 8) { out[offset++] = (unsigned char)acc; acc >>= 8; bits -= 8; }
    }
}
static int unpack(F *out, const unsigned char *in, int n, int width, int canonical) {
    uint32_t acc = 0; unsigned bits = 0; size_t offset = 0;
    for (int i = 0; i < n; ++i) {
        while (bits < (unsigned)width) { acc |= (uint32_t)in[offset++] << bits; bits += 8; }
        unsigned x = acc & ((1u << width) - 1); acc >>= width; bits -= (unsigned)width;
        if (canonical && width == 12 && x >= Q) return 0;
        out[i] = (F)(width == 12 ? x % Q : x);
    }
    return 1;
}
static F compress(F x, int bits) { return (F)(((x * (1u << bits) + Q / 2) / Q) & ((1u << bits) - 1)); }
static F decompress(F x, int bits) { return (F)((Q * x + (1u << (bits - 1))) >> bits); }

static int sample(Module *s, F *out, const unsigned char *seed, unsigned row, unsigned column) {
    unsigned char input[34]; memcpy(input, seed, 32); input[32] = (unsigned char)column; input[33] = (unsigned char)row;
    size_t length = 3 * (size_t)s->n, offset = 0; int used = 0;
    while (length <= 65536) {
        unsigned char *bytes = malloc(length); if (!bytes) return 0;
        if (!hash(s, "matrix", EVP_shake128(), input, sizeof(input), bytes, length, 1)) { free(bytes); return 0; }
        while (offset + 3 <= length && used < s->n) {
            unsigned a = bytes[offset] + 256 * (bytes[offset + 1] & 15);
            unsigned b = (bytes[offset + 1] >> 4) + 16 * bytes[offset + 2]; offset += 3;
            if (a < Q) out[used++] = (F)a;
            if (b < Q && used < s->n) out[used++] = (F)b;
        }
        free(bytes); if (used == s->n) return 1; length *= 2;
    }
    return 0;
}

static int noise(Module *s, F *out, const unsigned char *seed, unsigned nonce, int eta) {
    unsigned char input[33], bytes[2 * eta * s->n / 8];
    memcpy(input, seed, 32); input[32] = (unsigned char)nonce;
    if (!hash(s, "noise", EVP_shake256(), input, sizeof(input), bytes, sizeof(bytes), 1)) return 0;
    for (int i = 0; i < s->n; ++i) {
        int value = 0;
        for (int j = 0; j < eta; ++j) {
            int a = 2 * eta * i + j, b = a + eta;
            value += ((bytes[a / 8] >> (a % 8)) & 1) - ((bytes[b / 8] >> (b % 8)) & 1);
        }
        out[i] = mod(value);
    }
    OPENSSL_cleanse(bytes, sizeof(bytes)); return 1;
}

static int encrypt(Module *s, unsigned char *ct, const unsigned char *pk,
                   const unsigned char *message, const unsigned char *coins) {
    int n = s->n; size_t width = (size_t)n * 12 / 8;
    F matrix[2][2][n], public[2][n], r[2][n], e[2][n], e2[n], temp[n], v[n];
    int ok = 0;
    for (unsigned i = 0; i < 2; ++i) {
        unpack(public[i], pk + i * width, n, 12, 0);
        for (unsigned j = 0; j < 2; ++j) if (!sample(s, matrix[i][j], pk + 2 * width, i, j)) goto end;
        if (!noise(s, r[i], coins, i, 3) || !noise(s, e[i], coins, 2 + i, 2)) goto end;
        ntt(s, r[i], 0);
    }
    if (!noise(s, e2, coins, 4, 2)) goto end;
    for (unsigned i = 0; i < 2; ++i) {
        dot(s, temp, matrix[0][i], matrix[1][i], r[0], r[1]); ntt(s, temp, 1);
        for (int j = 0; j < n; ++j) temp[j] = compress(mod((int)temp[j] + e[i][j]), 10);
        pack(ct + i * (size_t)n * 10 / 8, temp, n, 10);
    }
    dot(s, v, public[0], public[1], r[0], r[1]); ntt(s, v, 1);
    unpack(temp, message, n, 1, 0);
    for (int j = 0; j < n; ++j) v[j] = compress(mod((int)v[j] + e2[j] + decompress(temp[j], 1)), 4);
    pack(ct + 2 * (size_t)n * 10 / 8, v, n, 4); ok = 1;
end:
    OPENSSL_cleanse(r, sizeof(r)); OPENSSL_cleanse(e, sizeof(e)); OPENSSL_cleanse(e2, sizeof(e2));
    OPENSSL_cleanse(temp, sizeof(temp)); OPENSSL_cleanse(v, sizeof(v)); return ok;
}

static void decrypt(Module *s, unsigned char *message, const unsigned char *sk, const unsigned char *ct) {
    int n = s->n; F secret[2][n], u[2][n], v[n], product[n];
    for (unsigned i = 0; i < 2; ++i) {
        unpack(secret[i], sk + i * (size_t)n * 12 / 8, n, 12, 0);
        unpack(u[i], ct + i * (size_t)n * 10 / 8, n, 10, 0);
        for (int j = 0; j < n; ++j) u[i][j] = decompress(u[i][j], 10);
        ntt(s, u[i], 0);
    }
    unpack(v, ct + 2 * (size_t)n * 10 / 8, n, 4, 0);
    dot(s, product, secret[0], secret[1], u[0], u[1]); ntt(s, product, 1);
    for (int j = 0; j < n; ++j) v[j] = compress(mod((int)decompress(v[j], 4) - product[j]), 1);
    pack(message, v, n, 1);
    OPENSSL_cleanse(secret, sizeof(secret)); OPENSSL_cleanse(product, sizeof(product)); OPENSSL_cleanse(v, sizeof(v));
}

int module_keygen_fixed(void *state, ce_input coins, ce_buffer *pk, ce_buffer *sk) {
    Module *s = state; int n = s->n, rc = CE_ERROR;
    unsigned char input[33], expanded[64], hpk[32]; F matrix[2][2][n], secret[2][n], error[2][n], temp[n];
    if (coins.length != 64) return CE_REJECT;
    if (pk->capacity < s->pk || sk->capacity < s->sk) return CE_CAPACITY;
    memcpy(input, coins.data, 32); input[32] = 2;
    if (!hash(s, "keygen", EVP_sha3_512(), input, sizeof(input), expanded, sizeof(expanded), 0)) goto end;
    for (unsigned i = 0; i < 2; ++i) {
        for (unsigned j = 0; j < 2; ++j) if (!sample(s, matrix[i][j], expanded, i, j)) goto end;
        if (!noise(s, secret[i], expanded + 32, i, 3) || !noise(s, error[i], expanded + 32, 2 + i, 3)) goto end;
        ntt(s, secret[i], 0); ntt(s, error[i], 0);
    }
    for (unsigned i = 0; i < 2; ++i) {
        dot(s, temp, matrix[i][0], matrix[i][1], secret[0], secret[1]);
        for (int j = 0; j < n; ++j) temp[j] = mod((int)temp[j] + error[i][j]);
        pack(pk->data + i * (size_t)n * 12 / 8, temp, n, 12);
        pack(sk->data + i * (size_t)n * 12 / 8, secret[i], n, 12);
    }
    memcpy(pk->data + s->pk - 32, expanded, 32);
    if (!hash(s, "public-key-hash", EVP_sha3_256(), pk->data, s->pk, hpk, 32, 0)) goto end;
    memcpy(sk->data + 3 * n, pk->data, s->pk); memcpy(sk->data + s->sk - 64, hpk, 32); memcpy(sk->data + s->sk - 32, coins.data + 32, 32);
    pk->length = s->pk; sk->length = s->sk; rc = CE_OK;
end:
    OPENSSL_cleanse(expanded, sizeof(expanded)); OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(error, sizeof(error)); OPENSSL_cleanse(temp, sizeof(temp)); return rc;
}

int ce_keygen(void *state, ce_buffer *pk, ce_buffer *sk) {
    unsigned char coins[64]; if (RAND_priv_bytes(coins, sizeof(coins)) != 1) return CE_ERROR;
    int rc = module_keygen_fixed(state, (ce_input){coins, sizeof(coins)}, pk, sk);
    OPENSSL_cleanse(coins, sizeof(coins)); return rc;
}

int module_encapsulate_fixed(void *state, ce_input pk, ce_input message, ce_buffer *ct, ce_buffer *ss) {
    Module *s = state; F decoded[2 * s->n]; unsigned char input[s->n / 8 + 32], expanded[64]; int rc = CE_ERROR;
    if (pk.length != s->pk || message.length != (size_t)s->n / 8) return CE_REJECT;
    if (ct->capacity < s->ct || ss->capacity < 32) return CE_CAPACITY;
    if (!unpack(decoded, pk.data, 2 * s->n, 12, 1)) return CE_REJECT;
    memcpy(input, message.data, message.length);
    if (!hash(s, "public-key-hash", EVP_sha3_256(), pk.data, pk.length, input + message.length, 32, 0) ||
        !hash(s, "encapsulation", EVP_sha3_512(), input, sizeof(input), expanded, 64, 0) ||
        !encrypt(s, ct->data, pk.data, message.data, expanded + 32)) goto end;
    memcpy(ss->data, expanded, 32); ct->length = s->ct; ss->length = 32; rc = CE_OK;
end:
    OPENSSL_cleanse(input, sizeof(input)); OPENSSL_cleanse(expanded, sizeof(expanded)); return rc;
}

int ce_encapsulate(void *state, ce_input pk, ce_buffer *ct, ce_buffer *ss) {
    Module *s = state; unsigned char message[s->n / 8];
    if (RAND_priv_bytes(message, sizeof(message)) != 1) return CE_ERROR;
    int rc = module_encapsulate_fixed(state, pk, (ce_input){message, sizeof(message)}, ct, ss);
    OPENSSL_cleanse(message, sizeof(message)); return rc;
}

int ce_decapsulate(void *state, ce_input sk, ce_input ct, ce_buffer *ss) {
    Module *s = state; int rc = CE_ERROR;
    if (sk.length != s->sk || ct.length != s->ct) return CE_REJECT;
    if (ss->capacity < 32) return CE_CAPACITY;
    unsigned char hpk[32], input[s->n / 8 + 32], expanded[64], fallback[32], reject[32 + s->ct], reconstructed[s->ct];
    const unsigned char *pk = sk.data + 3 * s->n;
    if (!hash(s, "public-key-hash", EVP_sha3_256(), pk, s->pk, hpk, 32, 0)) goto end;
    if (CRYPTO_memcmp(hpk, sk.data + s->sk - 64, 32)) { rc = CE_REJECT; goto end; }
    decrypt(s, input, sk.data, ct.data); memcpy(input + s->n / 8, hpk, 32);
    memcpy(reject, sk.data + s->sk - 32, 32); memcpy(reject + 32, ct.data, s->ct);
    if (!hash(s, "encapsulation", EVP_sha3_512(), input, sizeof(input), expanded, 64, 0) ||
        !hash(s, "rejection", EVP_shake256(), reject, sizeof(reject), fallback, 32, 1) ||
        !encrypt(s, reconstructed, pk, input, expanded + 32)) goto end;
    unsigned char mask = (unsigned char)-(CRYPTO_memcmp(reconstructed, ct.data, s->ct) != 0);
    for (size_t i = 0; i < 32; ++i) ss->data[i] = (expanded[i] & (unsigned char)~mask) | (fallback[i] & mask);
    ss->length = 32; rc = CE_OK;
end:
    OPENSSL_cleanse(input, sizeof(input)); OPENSSL_cleanse(expanded, sizeof(expanded));
    OPENSSL_cleanse(fallback, sizeof(fallback)); OPENSSL_cleanse(reject, sizeof(reject)); return rc;
}
int ce_self_test(const ce_config *config) { (void)config; return CE_UNSUPPORTED; }
