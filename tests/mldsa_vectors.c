/**
 * @file mldsa_vectors.c
 * @brief ML-DSA-87 against the shared cross-SDK vectors (tests/fixtures/mldsa-vectors.json,
 *        vendored from sdks/shared-test-results; a missing or unparsable file fails).
 *
 *   keygen, acvp_keygen          public key from seed equals expectedPublicKey
 *   sign_deterministic,          knishio_mldsa87_sign_deterministic (with the case's context,
 *   sign_context                 empty when absent) reproduces expectedSignature byte for byte,
 *                                and verify accepts it under that context
 *   sign_rnd                     the same through knishio_mldsa87_sign_with_rnd with the
 *                                vector's rnd
 *   verify, verify_context,      knishio_mldsa87_verify(..., context) equals expectedValid (a
 *   acvp_sigver                  public key or signature of the wrong length must be rejected; the
 *                                fixed-size C API cannot take it, so the length check is the
 *                                rejection)
 *   wallet_identity              the wallet's public key (base64) equals expectedPublicKey; fresh
 *                                hedged signatures verify under it and differ
 * Each section's case names are checked in order before any loop. Hedged signing is checked
 * against a second context and the deterministic signature, and a 256-byte context must be
 * refused. The backend check proves which implementation this build signs with (kcore in the
 * KNISHIO_USE_KCORE lane against kcore 0.3.0+).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "knishio/knishio.h"
#include "knishio/wallet.h"
#include "knishio/crypto/mldsa.h"
#include "knishio/utils/encoding.h"
#include "mldsa_internal.h"

#ifndef KNISHIO_MLDSA_VECTORS_PATH
#define KNISHIO_MLDSA_VECTORS_PATH "tests/fixtures/mldsa-vectors.json"
#endif
#ifndef KNISHIO_EXPECT_MLDSA_BACKEND
#define KNISHIO_EXPECT_MLDSA_BACKEND "mldsa-native"
#endif

static int g_failures = 0;
static int g_checks = 0;

static void check(bool ok, const char *section, const char *name, const char *what) {
    g_checks++;
    if (!ok) {
        printf("  [FAIL] %s/%s — %s\n", section, name, what);
        g_failures++;
    }
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = NULL;
    if (sz > 0) {
        buf = malloc((size_t)sz + 1);
        if (buf) {
            size_t rd = fread(buf, 1, (size_t)sz, f);
            buf[rd] = '\0';
        }
    }
    fclose(f);
    return buf;
}

static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/** Decodes lowercase hex into a fresh buffer (*len bytes; a 1-byte buffer for ""). NULL on error. */
static uint8_t *unhex(const char *hex, size_t *len) {
    if (!hex) return NULL;
    size_t n = strlen(hex);
    if (n % 2) return NULL;
    uint8_t *out = malloc(n / 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *len = n / 2;
    return out;
}

static const char *str_of(const cJSON *o, const char *key) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o, key));
}

/** The section's tests array, after checking its case names equal `names` in order. */
static const cJSON *section_tests(const cJSON *vectors, const char *section, const char *const *names,
                                  size_t count) {
    const cJSON *tests = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(vectors, section), "tests");
    bool ok = cJSON_IsArray(tests) && (size_t)cJSON_GetArraySize(tests) == count;
    for (size_t i = 0; ok && i < count; i++) {
        const char *name = str_of(cJSON_GetArrayItem(tests, (int)i), "name");
        ok = name && strcmp(name, names[i]) == 0;
    }
    check(ok, section, "(case names)", "ordered case-name list differs from the expected one");
    return ok ? tests : NULL;
}

/** Decodes the optional "context" field; an absent field is the empty context. */
static uint8_t *context_of(const cJSON *t, size_t *len) {
    const char *hex = str_of(t, "context");
    return unhex(hex ? hex : "", len);
}

static void test_keygen(const cJSON *tests, const char *section) {
    const cJSON *t;
    cJSON_ArrayForEach(t, tests) {
        const char *name = str_of(t, "name");
        size_t seed_len = 0, pk_len = 0;
        uint8_t *seed = unhex(str_of(t, "seed"), &seed_len);
        uint8_t *expect = unhex(str_of(t, "expectedPublicKey"), &pk_len);
        uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
        bool ok = seed && expect && seed_len == KNISHIO_MLDSA87_SEED_BYTES &&
                  pk_len == KNISHIO_MLDSA87_PUBLIC_KEY_BYTES &&
                  knishio_mldsa87_public_key_from_seed(seed, pk) == KNISHIO_SUCCESS &&
                  memcmp(pk, expect, sizeof pk) == 0;
        check(ok, section, name, "public key differs");
        free(seed);
        free(expect);
    }
}

/** with_rnd: sign through knishio_mldsa87_sign_with_rnd with the vector's rnd; otherwise through
 *  the public knishio_mldsa87_sign_deterministic. */
static void test_sign(const cJSON *tests, const char *section, bool with_rnd) {
    const cJSON *t;
    cJSON_ArrayForEach(t, tests) {
        const char *name = str_of(t, "name");
        size_t seed_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0, rnd_len = KNISHIO_MLDSA87_SEED_BYTES;
        uint8_t *seed = unhex(str_of(t, "seed"), &seed_len);
        uint8_t *msg = unhex(str_of(t, "message"), &msg_len);
        uint8_t *ctx = context_of(t, &ctx_len);
        uint8_t *expect = unhex(str_of(t, "expectedSignature"), &sig_len);
        uint8_t *rnd = with_rnd ? unhex(str_of(t, "rnd"), &rnd_len) : calloc(32, 1);
        uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
        uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
        bool shaped = seed && msg && ctx && expect && rnd && seed_len == 32 && rnd_len == 32 &&
                      sig_len == KNISHIO_MLDSA87_SIGNATURE_BYTES;
        check(shaped, section, name, "malformed vector");
        if (shaped) {
            const uint8_t *m = msg_len ? msg : NULL;
            const uint8_t *c = ctx_len ? ctx : NULL;
            check(knishio_mldsa87_public_key_from_seed(seed, pk) == KNISHIO_SUCCESS &&
                      knishio_mldsa87_verify(pk, m, msg_len, c, ctx_len, expect),
                  section, name, "expectedSignature does not verify");
            const knishio_error_t rc =
                with_rnd ? knishio_mldsa87_sign_with_rnd(seed, m, msg_len, c, ctx_len, rnd, sig)
                         : knishio_mldsa87_sign_deterministic(seed, m, msg_len, c, ctx_len, sig);
            check(rc == KNISHIO_SUCCESS && memcmp(sig, expect, sizeof sig) == 0, section, name,
                  "signature differs from expectedSignature");
        }
        free(seed);
        free(msg);
        free(ctx);
        free(expect);
        free(rnd);
    }
}

static void test_verify(const cJSON *tests, const char *section) {
    const cJSON *t;
    cJSON_ArrayForEach(t, tests) {
        const char *name = str_of(t, "name");
        size_t pk_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0;
        uint8_t *pk = unhex(str_of(t, "publicKey"), &pk_len);
        uint8_t *msg = unhex(str_of(t, "message"), &msg_len);
        uint8_t *ctx = context_of(t, &ctx_len);
        uint8_t *sig = unhex(str_of(t, "signature"), &sig_len);
        const cJSON *ev = cJSON_GetObjectItemCaseSensitive(t, "expectedValid");
        bool shaped = pk && msg && ctx && sig && cJSON_IsBool(ev);
        check(shaped, section, name, "malformed vector");
        if (shaped) {
            bool valid = pk_len == KNISHIO_MLDSA87_PUBLIC_KEY_BYTES &&
                         sig_len == KNISHIO_MLDSA87_SIGNATURE_BYTES &&
                         knishio_mldsa87_verify(pk, msg_len ? msg : NULL, msg_len, ctx_len ? ctx : NULL,
                                                ctx_len, sig);
            check(valid == (bool)cJSON_IsTrue(ev), section, name, "verdict differs from expectedValid");
        }
        free(pk);
        free(msg);
        free(ctx);
        free(sig);
    }
}

/** Hedged signing under a context, and the 255-byte context limit. */
static void test_hedged_and_limits(void) {
    uint8_t seed[KNISHIO_MLDSA87_SEED_BYTES];
    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)i;
    static const uint8_t msg[] = "KnishIO ML-DSA hedged";
    static const uint8_t ctx[] = "ctx-a";
    static const uint8_t other[] = "ctx-b";
    const size_t mlen = sizeof msg - 1, clen = sizeof ctx - 1;
    uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
    uint8_t hedged[KNISHIO_MLDSA87_SIGNATURE_BYTES], det[KNISHIO_MLDSA87_SIGNATURE_BYTES];
    bool ok = knishio_mldsa87_public_key_from_seed(seed, pk) == KNISHIO_SUCCESS &&
              knishio_mldsa87_sign(seed, msg, mlen, ctx, clen, hedged) == KNISHIO_SUCCESS &&
              knishio_mldsa87_sign_deterministic(seed, msg, mlen, ctx, clen, det) == KNISHIO_SUCCESS;
    check(ok, "hedged", "(sign)", "signing failed");
    if (ok) {
        check(knishio_mldsa87_verify(pk, msg, mlen, ctx, clen, hedged), "hedged", "(context)",
              "hedged signature does not verify under its context");
        check(!knishio_mldsa87_verify(pk, msg, mlen, other, sizeof other - 1, hedged), "hedged",
              "(other context)", "hedged signature verifies under a different context");
        check(memcmp(hedged, det, sizeof det) != 0, "hedged", "(differs)",
              "hedged signature equals the deterministic one");
    }

    uint8_t too_long[KNISHIO_MLDSA87_CONTEXT_MAX_BYTES + 1] = {0};
    uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
    check(knishio_mldsa87_sign(seed, msg, mlen, too_long, sizeof too_long, sig) == KNISHIO_ERROR_INVALID_ARGS &&
              knishio_mldsa87_sign_deterministic(seed, msg, mlen, too_long, sizeof too_long, sig) ==
                  KNISHIO_ERROR_INVALID_ARGS,
          "limits", "(sign 256)", "a 256-byte context must give INVALID_ARGS");
    check(!knishio_mldsa87_verify(pk, msg, mlen, too_long, sizeof too_long, det), "limits", "(verify 256)",
          "a 256-byte context must verify false");
}

static void test_wallet_identity(const cJSON *tests) {
    static const uint8_t message[] = "KnishIO ML-DSA wallet";
    const cJSON *t;
    cJSON_ArrayForEach(t, tests) {
        const char *name = str_of(t, "name");
        const cJSON *ver = cJSON_GetObjectItemCaseSensitive(t, "otsVersion");
        knishio_wallet_t *w = NULL;
        bool made = cJSON_IsNumber(ver) &&
                    knishio_wallet_create_with_ots_version(&w, str_of(t, "secret"), str_of(t, "token"),
                                                           str_of(t, "position"), (int)ver->valuedouble);
        check(made, "wallet_identity", name, "wallet creation failed");
        if (!made) continue;
        uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
        uint8_t sig1[KNISHIO_MLDSA87_SIGNATURE_BYTES], sig2[KNISHIO_MLDSA87_SIGNATURE_BYTES];
        char *pk_b64 = NULL;
        bool ok = knishio_wallet_mldsa_public_key(w, pk) == KNISHIO_SUCCESS &&
                  knishio_base64_encode(pk, sizeof pk, &pk_b64) && pk_b64 &&
                  strcmp(pk_b64, str_of(t, "expectedPublicKey")) == 0;
        check(ok, "wallet_identity", name, "public key differs from expectedPublicKey");
        ok = knishio_wallet_sign_mldsa(w, message, sizeof message - 1, sig1) == KNISHIO_SUCCESS &&
             knishio_wallet_sign_mldsa(w, message, sizeof message - 1, sig2) == KNISHIO_SUCCESS &&
             knishio_mldsa87_verify(pk, message, sizeof message - 1, NULL, 0, sig1) &&
             knishio_mldsa87_verify(pk, message, sizeof message - 1, NULL, 0, sig2) &&
             memcmp(sig1, sig2, sizeof sig1) != 0;
        check(ok, "wallet_identity", name, "fresh signatures do not verify or are not hedged");
        free(pk_b64);
        knishio_wallet_free(w);
    }

    /* A wallet without a key (e.g. one known only by bundle and address) has no ML-DSA identity.
     * The public constructors all derive a key from a secret, so build the keyless struct here. */
    knishio_wallet_t *keyless = calloc(1, sizeof *keyless);
    uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
    uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
    check(keyless != NULL &&
              knishio_wallet_mldsa_public_key(keyless, pk) == KNISHIO_ERROR_INVALID_ARGS &&
              knishio_wallet_sign_mldsa(keyless, message, sizeof message - 1, sig) == KNISHIO_ERROR_INVALID_ARGS,
          "wallet_identity", "(keyless)", "a wallet without a key must refuse with INVALID_ARGS");
    free(keyless);
}

int main(void) {
    printf("ML-DSA-87 vectors (%s), backend %s\n", KNISHIO_MLDSA_VECTORS_PATH, knishio_mldsa87_backend());
    check(strcmp(knishio_mldsa87_backend(), KNISHIO_EXPECT_MLDSA_BACKEND) == 0, "backend",
          KNISHIO_EXPECT_MLDSA_BACKEND, "this build signs with a different backend");
    char *text = slurp(KNISHIO_MLDSA_VECTORS_PATH);
    cJSON *root = text ? cJSON_Parse(text) : NULL;
    const cJSON *vectors = cJSON_GetObjectItemCaseSensitive(root, "vectors");
    if (!vectors) {
        printf("  [FAIL] cannot read %s\n", KNISHIO_MLDSA_VECTORS_PATH);
        free(text);
        cJSON_Delete(root);
        return 1;
    }
    static const char *const keygen[] = {"seed_counting", "seed_zero", "seed_ff"};
    static const char *const det[] = {"empty_message", "ascii_probe", "kilobyte"};
    static const char *const rnd[] = {"ascii_probe_rnd07", "kilobyte_rnd_counting"};
    static const char *const verify[] = {
        "valid", "message_changed", "signature_first_byte", "signature_middle_byte",
        "signature_last_byte", "signature_truncated", "signature_extended", "signature_empty",
        "wrong_public_key", "public_key_truncated"};
    static const char *const wallet[] = {
        "hex_secret_user_v1", "hex_secret_user_v2", "nonhex_secret_test_v1",
        "nonhex_secret_test_v2", "hex_secret_empty_token_v1", "hex_secret_empty_token_v2"};
    static const char *const sign_ctx[] = {"context_ascii", "context_255", "context_one_byte_empty_message"};
    static const char *const verify_ctx[] = {"valid", "context_missing", "context_changed", "context_too_long",
                                             "empty_context_signature_with_context"};
    static const char *const acvp_keygen[] = {
        "tc51", "tc52", "tc53", "tc54", "tc55", "tc56", "tc57", "tc58", "tc59", "tc60", "tc61", "tc62", "tc63",
        "tc64", "tc65", "tc66", "tc67", "tc68", "tc69", "tc70", "tc71", "tc72", "tc73", "tc74", "tc75"};
    static const char *const acvp_sigver[] = {"tc61", "tc62", "tc63", "tc64", "tc65", "tc66", "tc67", "tc68",
                                              "tc69", "tc70", "tc71", "tc72", "tc73", "tc74", "tc75"};
    /* All nine sections' case names first, then the loops. */
    const cJSON *t_keygen = section_tests(vectors, "keygen", keygen, 3);
    const cJSON *t_det = section_tests(vectors, "sign_deterministic", det, 3);
    const cJSON *t_rnd = section_tests(vectors, "sign_rnd", rnd, 2);
    const cJSON *t_verify = section_tests(vectors, "verify", verify, 10);
    const cJSON *t_wallet = section_tests(vectors, "wallet_identity", wallet, 6);
    const cJSON *t_sign_ctx = section_tests(vectors, "sign_context", sign_ctx, 3);
    const cJSON *t_verify_ctx = section_tests(vectors, "verify_context", verify_ctx, 5);
    const cJSON *t_acvp_keygen = section_tests(vectors, "acvp_keygen", acvp_keygen, 25);
    const cJSON *t_acvp_sigver = section_tests(vectors, "acvp_sigver", acvp_sigver, 15);
    test_keygen(t_keygen, "keygen");
    test_sign(t_det, "sign_deterministic", false);
    test_sign(t_rnd, "sign_rnd", true);
    test_verify(t_verify, "verify");
    test_wallet_identity(t_wallet);
    test_sign(t_sign_ctx, "sign_context", false);
    test_verify(t_verify_ctx, "verify_context");
    test_keygen(t_acvp_keygen, "acvp_keygen");
    test_verify(t_acvp_sigver, "acvp_sigver");
    test_hedged_and_limits();
    cJSON_Delete(root);
    free(text);
    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
