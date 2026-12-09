#ifndef KNISHIO_CLIENT_H
#define KNISHIO_CLIENT_H

/**
 * @file client.h
 * @brief Main KnishIO client interface
 * 
 * Provides the primary client API for interacting with KnishIO distributed ledger
 */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
/* knishio_error_t and knishio_client_config_t. knishio.h defines both before it includes
 * this header, so the include guard makes the cycle harmless in either order. */
#include "knishio/knishio.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declarations */
typedef struct knishio_client knishio_client_t;

/* Forward declarations for auth integration */
typedef struct knishio_auth_token knishio_auth_token_t;
typedef struct knishio_wallet knishio_wallet_t;

/* Client management functions */

/**
 * @brief Create a new KnishIO client
 * @param client Client pointer (output)
 * @param config Client configuration
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_create(knishio_client_t **client, const knishio_client_config_t *config);

/**
 * @brief Destroy KnishIO client
 * @param client Client to destroy
 */
void knishio_client_destroy(knishio_client_t *client);

/* Authentication functions */

/**
 * @brief Set authentication token for client
 * All subsequent requests will use this token for authentication
 * 
 * @param client KnishIO client instance
 * @param auth_token Authentication token to use
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_set_auth_token(knishio_client_t *client,
                                              knishio_auth_token_t *auth_token);

/**
 * @brief Get current authentication token from client
 * 
 * @param client KnishIO client instance
 * @return Current auth token or NULL if not authenticated
 */
knishio_auth_token_t* knishio_client_get_auth_token(const knishio_client_t* client);

/**
 * @brief Get the client's configured cell slug (the cell molecules are submitted to)
 *
 * @param client KnishIO client instance
 * @return Cell slug or NULL (do not free)
 */
const char* knishio_client_get_cell_slug(const knishio_client_t* client);

/**
 * @brief Set the client's cell slug (JS setCellSlug); the client keeps its own copy
 *
 * @param client KnishIO client instance
 * @param cell_slug New cell slug, or NULL for none
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_NULL_POINTER for a NULL client, KNISHIO_ERROR_MEMORY
 *         when the copy cannot be allocated (the old value is kept)
 */
knishio_error_t knishio_client_set_cell_slug(knishio_client_t* client, const char* cell_slug);

/**
 * @brief Clear authentication from client
 * Removes authentication token and clears auth headers
 * 
 * @param client KnishIO client instance
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_clear_auth(knishio_client_t *client);
/**
 * @brief Get client's active ML-KEM parameter set (1024 or 768)
 */
int knishio_client_get_mlkem_parameter_set(const knishio_client_t* client);

/**
 * @brief Set client's active ML-KEM parameter set (1024 or 768)
 */
void knishio_client_set_mlkem_parameter_set(knishio_client_t* client, int param_set);

/**
 * @brief OTS version of the keys this client creates from its secret (2 default, or 1);
 *        2 when client is NULL
 */
int knishio_client_get_ots_version(const knishio_client_t* client);

/**
 * @brief Set the OTS version of the keys this client creates from its secret
 *
 * Wallets the ledger returns keep the version their address was derived at.
 * @return KNISHIO_SUCCESS, or KNISHIO_ERROR_INVALID_ARGS for a NULL client or a version other
 *         than 1 or 2 (the message goes to the global error handler)
 */
knishio_error_t knishio_client_set_ots_version(knishio_client_t* client, int ots_version);

/**
 * @brief Pin the validator's ML-KEM public key by its fingerprint
 *
 * The fingerprint is the hex SHA-256 of the raw key bytes (the validator's kem_fingerprint).
 * While a pin is set, knishio_client_set_cipher_context refuses a key that is absent, not
 * strict base64, or whose fingerprint differs, with KNISHIO_ERROR_AUTHORIZATION_REJECTED; the
 * refused key is not stored. The sign-in calls return that error.
 * @param hex64 64 hex characters, either case (stored lowercase), or NULL to clear the pin
 * @return KNISHIO_SUCCESS, or KNISHIO_ERROR_INVALID_ARGS for a NULL client or a malformed
 *         fingerprint (the message goes to the global error handler; the old pin is kept)
 */
knishio_error_t knishio_client_set_validator_key_fingerprint(knishio_client_t* client,
                                                             const char* hex64);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_CLIENT_H */
