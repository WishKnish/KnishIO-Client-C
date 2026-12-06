/**
 * @file mldsa_internal.h
 * @brief Test-only ML-DSA-87 entry point with caller-supplied signing randomness. Not installed.
 *
 * rnd = 32 zero bytes is the FIPS 204 deterministic variant (knishio_mldsa87_sign_deterministic);
 * any other fixed rnd is test-only. Exists so the shared vectors can be reproduced byte for byte.
 */
#ifndef KNISHIO_CRYPTO_MLDSA_INTERNAL_H
#define KNISHIO_CRYPTO_MLDSA_INTERNAL_H

#include "knishio/crypto/mldsa.h"

#ifdef __cplusplus
extern "C" {
#endif

knishio_error_t knishio_mldsa87_sign_with_rnd(const uint8_t seed[32], const uint8_t *message,
                                              size_t message_len, const uint8_t *context,
                                              size_t context_len, const uint8_t rnd[32],
                                              uint8_t signature[4627]);

/** "kcore" when this build signs with KnishIO Crypto Core, "mldsa-native" otherwise. */
const char *knishio_mldsa87_backend(void);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_CRYPTO_MLDSA_INTERNAL_H */
