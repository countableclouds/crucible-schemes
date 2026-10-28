/* Controlled unit tests only; this file is never part of the experiment build. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <time.h>
#include <openssl/bn.h>
static int clock_calls, ctx_calls, ctx_get_calls, mul_calls;
static int fail_clock, fail_ctx, fail_sixth_get, fail_rng, wrong_product_bits, fail_last_mul, jump_clock;
static long fake_seconds;
static int fake_clock(clockid_t id, struct timespec *ts) {
    (void)id; ++clock_calls;
    if (fail_clock) return -1;
    ts->tv_sec = jump_clock && clock_calls > 1 ? 6 : fake_seconds; ts->tv_nsec = 0; return 0;
}
static BN_CTX *fake_ctx(void) { ++ctx_calls; return fail_ctx ? NULL : BN_CTX_secure_new(); }
static BIGNUM *fake_get(BN_CTX *ctx) {
    ++ctx_get_calls; return fail_sixth_get && ctx_get_calls == 6 ? NULL : BN_CTX_get(ctx);
}
static int fake_rand(BIGNUM *r, const BIGNUM *range, unsigned strength, BN_CTX *ctx) {
    return fail_rng ? 0 : BN_priv_rand_range_ex(r, range, strength, ctx);
}
static int fake_bits(const BIGNUM *a) { return wrong_product_bits ? 0 : BN_num_bits(a); }
static int fake_mul(BIGNUM *r, const BIGNUM *a, const BIGNUM *b, BN_CTX *ctx) {
    ++mul_calls; return fail_last_mul && mul_calls == 64 ? 0 : BN_mul(r, a, b, ctx);
}
#define clock_gettime fake_clock
#define BN_CTX_secure_new fake_ctx
#define BN_CTX_get fake_get
#define BN_priv_rand_range_ex fake_rand
#define BN_num_bits fake_bits
#define BN_mul fake_mul
#include "adapter.c"

static void reset_test(void) {
    clock_calls = ctx_calls = ctx_get_calls = mul_calls = 0;
    fail_clock = fail_ctx = fail_sixth_get = fail_rng = wrong_product_bits = fail_last_mul = jump_clock = 0;
    fake_seconds = 0;
#ifdef DIAGNOSTIC_TEST
    rsa_diag.reason = "unclassified-error"; rsa_diag.candidates = rsa_diag.pairs = 0;
#endif
}
static void reason(const char *expected) {
#ifdef DIAGNOSTIC_TEST
    assert(!strcmp(rsa_diag.reason, expected));
#else
    (void)expected;
#endif
}
int main(void) {
    Budget budget;
    reset_test(); budget = (Budget){0, 5}; fake_seconds = 6;
    assert(!spend(&budget) && clock_calls == 1); reason("deadline");
    reset_test(); budget = (Budget){0, 5}; fake_seconds = 4;
    assert(!spend(&budget) && clock_calls == 1); reason("candidate-limit");
    reset_test(); budget = (Budget){2, 5}; fake_seconds = 4;
    assert(spend(&budget) && clock_calls == 1 && budget.remaining == 1);
    reset_test(); budget = (Budget){2, 5}; fail_clock = 1;
    assert(!spend(&budget) && clock_calls == 1 && budget.remaining == 2); reason("clock-read");

    ResearchRSA s = {32, 4, 8, "unit-test-only"};
    unsigned char public_key[7] = {0}, private_key[8] = {0};
    ce_buffer pk = {public_key, 7, 0}, sk = {private_key, 8, 0};
    reset_test(); pk.capacity = 0; pk.length = 77; sk.length = 88;
    assert(ce_keygen(&s, &pk, &sk) == CE_CAPACITY && ctx_calls == 1 && clock_calls == 0);
    assert(pk.length == 77 && sk.length == 88); reason("capacity"); pk.capacity = 7;
    reset_test(); fail_ctx = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && clock_calls == 0);
    assert(pk.length == 77 && sk.length == 88); reason("unclassified-error");
    reset_test(); fail_clock = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && clock_calls == 1 && ctx_get_calls == 6); reason("clock-read");
    reset_test(); fail_clock = fail_sixth_get = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && clock_calls == 1 && ctx_get_calls == 6); reason("unclassified-error");
    reset_test(); jump_clock = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && clock_calls == 2); reason("deadline");
    reset_test(); fail_rng = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && clock_calls == 2); reason("unclassified-error");

    pk.length = sk.length = 0;
    reset_test(); wrong_product_bits = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && mul_calls == 64); reason("pair-limit");
    assert(pk.length == 0 && sk.length == 0);
    reset_test(); wrong_product_bits = fail_last_mul = 1;
    assert(ce_keygen(&s, &pk, &sk) == CE_ERROR && mul_calls == 64); reason("unclassified-error");
#ifdef DIAGNOSTIC_TEST
    assert(rsa_diag.pairs == 64 && rsa_diag.candidates > 0);
#endif
    reset_test();
    assert(ce_keygen(&s, &pk, &sk) == CE_OK && pk.length == 7 && sk.length == 8); reason("success");
    unsigned char ct_data[4], ss_data[32], got_data[32];
    ce_buffer ct = {ct_data,4,0}, ss = {ss_data,32,0}, got = {got_data,32,0};
    assert(ce_encapsulate(&s,(ce_input){pk.data,pk.length},&ct,&ss)==CE_OK);
    assert(ce_decapsulate(&s,(ce_input){sk.data,sk.length},(ce_input){ct.data,ct.length},&got)==CE_OK);
    assert(ss.length==32 && got.length==32 && !memcmp(ss.data,got.data,32));
    puts("controlled branch and small-key exchange checks passed");
    return 0;
}
