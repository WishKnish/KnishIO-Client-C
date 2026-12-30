/**
 * @file cipher_reply.h
 * @brief The validator's half of the CipherHash transport, for loopback tests
 */
#ifndef KNISHIO_TESTS_CIPHER_REPLY_H
#define KNISHIO_TESTS_CIPHER_REPLY_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "knishio/crypto/aes_gcm.h"
#include "knishio/crypto/cipher_hash.h"
#include "knishio/crypto/mlkem.h"
#include "knishio/utils/encoding.h"

/* The validator's CipherHash reply map: the reply OBJECT's bytes encrypted as-is and keyed by
 * hashShare(recipient pubkey). knishio_cipher_hash_encrypt() encrypts a request body as a JSON
 * string literal instead, which the client would decrypt to a quoted string. */
static inline char *encrypt_reply(const char *inner, const char *pubkey_b64) {
    unsigned char *pub = NULL;
    size_t pub_len = 0;
    uint8_t *sealed = NULL;
    size_t sealed_len = 0;
    char *ct_b64 = NULL, *msg_b64 = NULL, *share = NULL, *out = NULL;
    knishio_mlkem_ciphertext_t kem_ct;
    knishio_mlkem_shared_secret_t shared;
    if (knishio_base64_decode(pubkey_b64, &pub, &pub_len)
        && knishio_mlkem_encapsulate(pub, pub_len, &kem_ct, &shared) == KNISHIO_SUCCESS
        && knishio_aes_gcm_encrypt((const uint8_t *)inner, strlen(inner), shared.shared_secret,
                                   &sealed, &sealed_len) == KNISHIO_SUCCESS
        && knishio_base64_encode(kem_ct.ciphertext, kem_ct.ciphertext_len, &ct_b64)
        && knishio_base64_encode(sealed, sealed_len, &msg_b64)
        && knishio_cipher_hash_share(pubkey_b64, &share) == KNISHIO_SUCCESS) {
        cJSON *map = cJSON_CreateObject();
        cJSON *entry = cJSON_AddObjectToObject(map, share);
        cJSON_AddStringToObject(entry, "cipherText", ct_b64);
        cJSON_AddStringToObject(entry, "encryptedMessage", msg_b64);
        out = cJSON_PrintUnformatted(map);
        cJSON_Delete(map);
    }
    free(pub);
    free(sealed);
    free(ct_b64);
    free(msg_b64);
    free(share);
    return out;
}

#endif /* KNISHIO_TESTS_CIPHER_REPLY_H */
