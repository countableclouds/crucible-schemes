"""Exact-source diagnostic overlay; no registered adapter is changed."""
import hashlib

ORIGINAL_SHA256 = "0ac942a7504f50395c93f688c2a1290cbfdc0d7b60fe0ab23132edcc454cd4fe"
REPLACEMENTS = (
    ('typedef struct { unsigned remaining; double deadline; } Budget;',
     'typedef struct { unsigned remaining; double deadline; } Budget;\n'
     '/* Single-operation diagnostic driver only; never a registered implementation. */\n'
     'static struct { const char *reason; unsigned candidates, pairs; } rsa_diag;'),
    ('    return now >= 0 && now < budget->deadline;',
     '    if (now >= 0 && now < budget->deadline) return 1;\n'
     '    rsa_diag.reason = now < 0 ? "clock-read" : "deadline"; return 0;'),
    ('    if (!budget_ok(budget) || !budget->remaining) return 0;\n    --budget->remaining; return 1;',
     '    if (!budget_ok(budget)) return 0;\n'
     '    if (!budget->remaining) { rsa_diag.reason = "candidate-limit"; return 0; }\n'
     '    --budget->remaining; ++rsa_diag.candidates; return 1;'),
    ('    Certificate p = {0}, q = {0}; BN_CTX *ctx = BN_CTX_secure_new();',
     '    Certificate p = {0}, q = {0}; BN_CTX *ctx = BN_CTX_secure_new();\n'
     '    rsa_diag.reason = "unclassified-error"; rsa_diag.candidates = rsa_diag.pairs = 0;'),
    ('{ rc = CE_CAPACITY; goto end; }\n    if (!ctx || !certificate_init',
     '{ rc = CE_CAPACITY; rsa_diag.reason = "capacity"; goto end; }\n    if (!ctx || !certificate_init'),
    ('    if (!e || start < 0 || !BN_set_word(e, 65537)) goto context_end;',
     '    if (!e || start < 0 || !BN_set_word(e, 65537)) {\n'
     '        if (e && start < 0) rsa_diag.reason = "clock-read";\n'
     '        goto context_end;\n'
     '    }'),
    ('    for (int pair = 0; pair < 64; ++pair) {',
     '    for (int pair = 0; pair < 64; ++pair) {\n        ++rsa_diag.pairs;'),
    ('        pk->length = s->width + 3; sk->length = s->sk_bytes; rc = CE_OK; break;\n    }',
     '        pk->length = s->width + 3; sk->length = s->sk_bytes; rc = CE_OK; break;\n'
     '    }\n    if (rc != CE_OK) rsa_diag.reason = "pair-limit";'),
    ('    certificate_free(&p); certificate_free(&q); BN_CTX_free(ctx); return rc;',
     '    certificate_free(&p); certificate_free(&q); BN_CTX_free(ctx);\n'
     '    if (rc == CE_OK) rsa_diag.reason = "success";\n    return rc;'),
)


def instrument(original):
    if hashlib.sha256(original).hexdigest() != ORIGINAL_SHA256:
        raise ValueError("RSA diagnostic requires the exact original adapter")
    source = original.decode()
    # Keygen shares one declaration with decapsulation: scope this one overlay
    # to the keygen function, leaving every other function byte for byte intact.
    before, body = source.split('int ce_keygen(', 1)
    body, after = body.split('int rsa_encapsulate_fixed(', 1)
    for index, (old, new) in enumerate(REPLACEMENTS):
        target = before if index < 3 else body
        if target.count(old) != 1:
            raise ValueError("RSA diagnostic overlay does not match exact source")
        if index < 3: before = target.replace(old, new, 1)
        else: body = target.replace(old, new, 1)
    return (before + 'int ce_keygen(' + body + 'int rsa_encapsulate_fixed(' + after).encode()
