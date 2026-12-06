#ifndef KNISHIO_CRYPTO_MLDSA_H
#define KNISHIO_CRYPTO_MLDSA_H

/**
 * @file mldsa.h
 * @brief ML-DSA-87 signatures (FIPS 204, pure variant) for KnishIO SDK.
 *
 * The private key is the 32-byte key-generation seed; the expanded secret key never leaves the
 * library. knishio_mldsa87_sign is hedged (32 fresh random bytes per signature), so two
 * signatures of the same message differ; knishio_mldsa87_sign_deterministic is the FIPS 204
 * deterministic variant (rnd = 32 zero bytes). Sign and verify take an optional context string of
 * at most KNISHIO_MLDSA87_CONTEXT_MAX_BYTES bytes (context may be NULL when context_len is 0).
 * The backend is kcore when the SDK is built with KNISHIO_USE_KCORE=ON against KnishIO Crypto
 * Core 0.3.0 or later, otherwise the vendored mldsa-native. See docs/ML_DSA_SPECIFICATION.md in
 * the KnishIO monorepo.
 *
 * Signing needs about 122 KiB of stack (mldsa-native 105 KiB plus the SDK's own buffers and, with
 * kcore as the backend, kcore's; 117 KiB with the vendored build), which is close to the 128 KiB
 * default thread stack of musl; call it on a thread with at least 256 KiB.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "../error/context.h"

#define KNISHIO_MLDSA87_SEED_BYTES        32
#define KNISHIO_MLDSA87_PUBLIC_KEY_BYTES  2592
#define KNISHIO_MLDSA87_SIGNATURE_BYTES   4627
#define KNISHIO_MLDSA87_CONTEXT_MAX_BYTES 255

/**
 * @brief Public key of the ML-DSA-87 key pair generated from seed.
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_NULL_POINTER, or KNISHIO_ERROR_CRYPTO
 */
knishio_error_t knishio_mldsa87_public_key_from_seed(const uint8_t seed[32], uint8_t public_key[2592]);

/**
 * @brief Hedged signature of message (may be NULL when message_len is 0) under context (may be
 *        NULL when context_len is 0) with the key pair of seed.
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_NULL_POINTER, KNISHIO_ERROR_INVALID_ARGS (context longer
 *         than KNISHIO_MLDSA87_CONTEXT_MAX_BYTES), or KNISHIO_ERROR_CRYPTO
 *         (signature is left untouched on failure)
 */
knishio_error_t knishio_mldsa87_sign(const uint8_t seed[32], const uint8_t *message, size_t message_len,
                                     const uint8_t *context, size_t context_len, uint8_t signature[4627]);

/**
 * @brief FIPS 204 deterministic signature (rnd = 32 zero bytes); same arguments and results as
 *        knishio_mldsa87_sign. FIPS 204 recommends the hedged knishio_mldsa87_sign where side
 *        channels are a concern.
 */
knishio_error_t knishio_mldsa87_sign_deterministic(const uint8_t seed[32], const uint8_t *message,
                                                   size_t message_len, const uint8_t *context,
                                                   size_t context_len, uint8_t signature[4627]);

/**
 * @brief True when signature is a valid ML-DSA-87 signature of message under public_key and
 *        context. NULL arguments (other than a NULL message or context of length 0) and a context
 *        longer than KNISHIO_MLDSA87_CONTEXT_MAX_BYTES give false.
 */
bool knishio_mldsa87_verify(const uint8_t public_key[2592], const uint8_t *message, size_t message_len,
                            const uint8_t *context, size_t context_len, const uint8_t signature[4627]);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_CRYPTO_MLDSA_H */
