/**
 * @file mldsa.c
 * @brief ML-DSA-87 (FIPS 204, pure variant, external interface with context) for KnishIO SDK.
 */

#include "knishio/crypto/mldsa.h"
#include "knishio/utils/security.h"
#include "mldsa_internal.h"

#include <string.h>

#define MLDSA87_SECRET_KEY_BYTES 4896
#define MLDSA_RND_BYTES 32

/* With kcore linked (KNISHIO_USE_KCORE=ON) and kcore 0.3.0 or later (KNISHIO_KCORE_HAS_MLDSA,
 * set by CMakeLists.txt from the found package version) ML-DSA runs in kcore, which compiles the
 * same mldsa-native v2.1.0 code. Older kcore has no ML-DSA, so the vendored build is used. */
#include "../kcore_bridge.h"
#if defined(KNISHIO_HAVE_KCORE) && defined(KNISHIO_KCORE_HAS_MLDSA)
#define KNISHIO_MLDSA_BACKEND "kcore"
#else
#define KNISHIO_MLDSA_BACKEND "mldsa-native"
/* Vendored mldsa-native, src/crypto/mldsa_native_unit.c (prefix mldsa87). */
int mldsa87_keypair_internal(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]);
int mldsa87_signature_internal(uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *pre,
                               size_t prelen, const uint8_t rnd[32], const uint8_t sk[4896],
                               int externalmu);
int mldsa87_verify(const uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pk[2592]);
#endif

static void secure_zero(void *ptr, size_t size) {
    volatile unsigned char *p = ptr;
    while (size--) {
        *p++ = 0;
    }
}

static int backend_keypair(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]) {
#if defined(KNISHIO_HAVE_KCORE) && defined(KNISHIO_KCORE_HAS_MLDSA)
    return kcore_mldsa87_keypair(seed, pk, sk);
#else
    return mldsa87_keypair_internal(pk, sk, seed);
#endif
}

/* Pure ML-DSA.Sign with a context of at most 255 bytes (checked by the callers). */
static int backend_sign(uint8_t sig[4627], const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                        size_t ctxlen, const uint8_t rnd[32], const uint8_t sk[4896]) {
#if defined(KNISHIO_HAVE_KCORE) && defined(KNISHIO_KCORE_HAS_MLDSA)
    return kcore_mldsa87_sign(sk, msg, msglen, ctx, ctxlen, rnd, sig);
#else
    /* FIPS 204 pure-signing prefix: domain separator 0, context length, context bytes. */
    uint8_t pre[2 + KNISHIO_MLDSA87_CONTEXT_MAX_BYTES];
    pre[0] = 0x00;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen) {
        memcpy(pre + 2, ctx, ctxlen);
    }
    return mldsa87_signature_internal(sig, msg, msglen, pre, 2 + ctxlen, rnd, sk, 0);
#endif
}

static int backend_verify(const uint8_t pk[2592], const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                          size_t ctxlen, const uint8_t sig[4627]) {
#if defined(KNISHIO_HAVE_KCORE) && defined(KNISHIO_KCORE_HAS_MLDSA)
    return kcore_mldsa87_verify(pk, msg, msglen, ctx, ctxlen, sig);
#else
    return mldsa87_verify(sig, msg, msglen, ctx, ctxlen, pk);
#endif
}

const char *knishio_mldsa87_backend(void) {
    return KNISHIO_MLDSA_BACKEND;
}

knishio_error_t knishio_mldsa87_public_key_from_seed(const uint8_t seed[32], uint8_t public_key[2592]) {
    if (!seed || !public_key) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
    uint8_t sk[MLDSA87_SECRET_KEY_BYTES];
    const int rc = backend_keypair(pk, sk, seed);
    secure_zero(sk, sizeof sk);
    if (rc != 0) {
        return KNISHIO_ERROR_CRYPTO;
    }
    memcpy(public_key, pk, sizeof pk);
    return KNISHIO_SUCCESS;
}

knishio_error_t knishio_mldsa87_sign_with_rnd(const uint8_t seed[32], const uint8_t *message,
                                              size_t message_len, const uint8_t *context,
                                              size_t context_len, const uint8_t rnd[32],
                                              uint8_t signature[4627]) {
    if (!seed || !rnd || !signature || (!message && message_len != 0) || (!context && context_len != 0)) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    if (context_len > KNISHIO_MLDSA87_CONTEXT_MAX_BYTES) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
    uint8_t sk[MLDSA87_SECRET_KEY_BYTES];
    uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
    knishio_error_t result = KNISHIO_ERROR_CRYPTO;
    if (backend_keypair(pk, sk, seed) == 0 &&
        backend_sign(sig, message, message_len, context, context_len, rnd, sk) == 0) {
        memcpy(signature, sig, sizeof sig);
        result = KNISHIO_SUCCESS;
    }
    secure_zero(sk, sizeof sk);
    return result;
}

knishio_error_t knishio_mldsa87_sign(const uint8_t seed[32], const uint8_t *message, size_t message_len,
                                     const uint8_t *context, size_t context_len, uint8_t signature[4627]) {
    if (!seed || !signature || (!message && message_len != 0) || (!context && context_len != 0)) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    if (context_len > KNISHIO_MLDSA87_CONTEXT_MAX_BYTES) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    uint8_t rnd[MLDSA_RND_BYTES];
    if (!knishio_secure_random(rnd, sizeof rnd)) {
        return KNISHIO_ERROR_CRYPTO;
    }
    const knishio_error_t result =
        knishio_mldsa87_sign_with_rnd(seed, message, message_len, context, context_len, rnd, signature);
    secure_zero(rnd, sizeof rnd);
    return result;
}

knishio_error_t knishio_mldsa87_sign_deterministic(const uint8_t seed[32], const uint8_t *message,
                                                   size_t message_len, const uint8_t *context,
                                                   size_t context_len, uint8_t signature[4627]) {
    static const uint8_t zero_rnd[MLDSA_RND_BYTES] = {0};
    return knishio_mldsa87_sign_with_rnd(seed, message, message_len, context, context_len, zero_rnd,
                                         signature);
}

bool knishio_mldsa87_verify(const uint8_t public_key[2592], const uint8_t *message, size_t message_len,
                            const uint8_t *context, size_t context_len, const uint8_t signature[4627]) {
    if (!public_key || !signature || (!message && message_len != 0) || (!context && context_len != 0) ||
        context_len > KNISHIO_MLDSA87_CONTEXT_MAX_BYTES) {
        return false;
    }
    return backend_verify(public_key, message, message_len, context, context_len, signature) == 0;
}
