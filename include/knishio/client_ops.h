#ifndef KNISHIO_CLIENT_OPS_H
#define KNISHIO_CLIENT_OPS_H

/**
 * @file client_ops.h
 * @brief Unified client operations API for KnishIO C SDK
 * 
 * Provides complete functional alignment with JavaScript SDK.
 * All high-level operations matching JS KnishIOClient methods.
 * 
 * This is the primary header for client operations, providing:
 * - Token transfers and balance queries
 * - Wallet creation and management
 * - Token creation and minting
 * - Meta operations
 * - Full DLT functionality
 */

/* Include all operation headers for complete API */
#include "knishio/operations/transfer.h"
#include "knishio/operations/wallet.h"
#include "knishio/operations/token.h"
#include "knishio/operations/recovery.h"

/* Core includes */
#include "knishio/client.h"
#include "knishio/wallet.h"
#include "knishio/molecule.h"
#include "knishio/atom.h"
#include "knishio/auth_token.h"
#include "knishio/meta.h"
#include "knishio/storage/provider.h"
/* Forward declarations for the graphql operation/response types — declared here (rather than
 * #include "knishio/graphql.h") to avoid a circular include (graphql.h -> knishio.h -> client_ops.h).
 * knishio_client_execute_graphql only uses pointers to these; the full defs live in graphql.h. */
typedef struct knishio_graphql_operation knishio_graphql_operation_t;
typedef struct knishio_graphql_response knishio_graphql_response_t;

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Extended client structure with GraphQL support
 * Internal use only - users should use knishio_client_t
 */
typedef struct knishio_client_extended {
    knishio_client_t* base;                   /**< Base client pointer */
    struct knishio_graphql_client* graphql;   /**< GraphQL client */
    char* bundle_hash;                        /**< Client bundle hash */
    char* secret;                              /**< Client secret */
} knishio_client_extended_t;

/* High-level client operations for full JS SDK alignment */

/**
 * @brief Authentication settings for knishio_client_configure_auth
 */
typedef struct {
    char* secret;                   /**< Secret to store on the client (NULL leaves it unchanged) */
} knishio_client_auth_config_t;

/**
 * @brief Store the configured secret on the client (and in its secret storage, if attached)
 */
knishio_error_t knishio_client_configure_auth(
    knishio_client_t* client,
    const knishio_client_auth_config_t* config
);

/**
 * @brief Log in with a secret (JS requestAuthToken -> requestProfileAuthToken)
 *
 * Stores the secret, submits a signed U-isotope authorization molecule and sets the returned
 * token on the client.
 *
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_AUTHORIZATION_REJECTED when the validator refuses the
 *         authorization, KNISHIO_ERROR_OUTCOME_UNKNOWN when its answer was lost (resolve it before
 *         signing in again, see operations/recovery.h), KNISHIO_ERROR_UNAUTHENTICATED or
 *         KNISHIO_ERROR_HTTP_REQUEST when it was refused with an HTTP status, or a transport error
 */
knishio_error_t knishio_client_authenticate(
    knishio_client_t* client,
    const char* secret,
    bool encrypt
);

/**
 * @brief Initialize client with authentication
 * Combines client creation with auth token request
 * Equivalent to JS: new KnishIOClient() + requestAuthToken()
 *
 * On failure the client is destroyed and *client is NULL. After KNISHIO_ERROR_OUTCOME_UNKNOWN,
 * knishio_last_unknown_outcome() still has the sign-in's handle; resolve it with a client from
 * knishio_client_create() on the same endpoint.
 *
 * @param client Output client pointer
 * @param uri GraphQL endpoint URI
 * @param secret User secret for authentication
 * @param cell_slug Cell identifier (optional)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_init_authenticated(
    knishio_client_t** client,
    const char* uri,
    const char* secret,
    const char* cell_slug
);

/**
 * @brief Get client bundle hash
 * Equivalent to JavaScript: client.getBundle()
 * 
 * @param client KnishIO client instance
 * @return Bundle hash or NULL if not set (do not free)
 */
const char* knishio_client_get_bundle(knishio_client_t* client);

/**
 * @brief Set client secret
 * Equivalent to JavaScript: client.setSecret(secret)
 * 
 * @param client KnishIO client instance
 * @param secret Secret to set
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_set_secret(
    knishio_client_t* client,
    const char* secret
);

/**
 * @brief Attach a secret storage provider to the client.
 *
 * provider=NULL detaches any currently attached provider (retaining cleartext secret, if any).
 * bundle_hash (optional) selects an already-stored secret in the provider, allowing a client
 * that never saw the cleartext secret to sign and create molecules.
 * options are copied. If the client currently holds a cleartext secret and provider is non-NULL,
 * the secret is stored into the provider now and the cleartext copy is dropped.
 *
 * @param client KnishIO client instance
 * @param provider Secret storage provider instance (not owned; caller frees after client destruction)
 * @param bundle_hash Bundle hash of secret to select (optional, may be NULL)
 * @param options Storage configuration options (optional, may be NULL for defaults)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_set_secret_storage(
    knishio_client_t* client,
    knishio_secret_storage_provider_t* provider,
    const char* bundle_hash,
    const knishio_storage_options_t* options
);

/**
 * @brief Get the currently attached secret storage provider, or NULL if none attached.
 */
knishio_secret_storage_provider_t* knishio_client_get_secret_storage(const knishio_client_t* client);

/**
 * @brief Retrieve an owned copy of the active secret (either from in-memory cleartext or unwrapped JIT from storage).
 *
 * Caller MUST free the returned secret with knishio_secure_free(secret, len).
 *
 * @param client KnishIO client instance
 * @param secret_out Output pointer to dynamically allocated secret string
 * @param secret_len_out Output pointer to secret length
 * @return KNISHIO_SUCCESS on success, KNISHIO_ERROR_INVALID_STATE if no secret or stored secret found
 */
knishio_error_t knishio_client_retrieve_secret(
    knishio_client_t* client,
    char** secret_out,
    size_t* secret_len_out
);

/**
 * @brief A new wallet of the client's identity at a fresh random position (no ledger is read)
 *
 * It is not the wallet the validator expects a USER write to be signed with: use
 * knishio_client_get_source_wallet_continuid for that.
 *
 * @param client KnishIO client instance
 * @param token Token type (optional)
 * @param wallet Output wallet (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_get_source_wallet(
    knishio_client_t* client,
    const char* token,
    knishio_wallet_t** wallet
);

/**
 * @brief Get the signing source wallet at the bundle's live on-ledger ContinuID position.
 * Equivalent to JavaScript: client.getSourceWallet() (queries ContinuId and builds the wallet at
 * the returned position). Use this for non-auth molecules (token/wallet/claim creation) so the
 * source wallet binds to the bundle's current chain head and passes ContinuID chain validation.
 *
 * Only an explicit null from the validator counts as a bundle with no ContinuID yet; the wallet is
 * then at a fresh random position. When the read fails in any way (transport, HTTP status, GraphQL
 * errors, a missing, malformed or foreign wallet) an error is returned and *wallet is NULL: do not
 * sign anything, and call this again later.
 *
 * @param client KnishIO client instance
 * @param token Token type (optional; defaults to "USER")
 * @param wallet Output wallet (allocated, must be freed)
 * @return KNISHIO_SUCCESS; KNISHIO_ERROR_INVALID_RESPONSE for an unusable reply;
 *         KNISHIO_ERROR_WALLET_MISMATCH when the pointer is not a wallet of this secret; the
 *         transport's error otherwise
 */
knishio_error_t knishio_client_get_source_wallet_continuid(
    knishio_client_t* client,
    const char* token,
    knishio_wallet_t** wallet
);

/**
 * @brief Create and sign a molecule
 * Equivalent to JavaScript: client.createMolecule()
 * 
 * @param client KnishIO client instance
 * @param source_wallet Source wallet for signing
 * @param cell_slug Cell identifier (optional)
 * @param molecule Output molecule (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_create_molecule(
    knishio_client_t* client,
    knishio_wallet_t* source_wallet,
    const char* cell_slug,
    knishio_molecule_t** molecule
);

/**
 * @brief Propose a caller-built molecule to the network, as given
 * Equivalent to JavaScript: client.proposeMolecule(molecule) / MutationProposeMolecule
 *
 * The raw path: the molecule is sent unchanged and NOT checked locally, so negative tests and
 * chaos probes can submit deliberately invalid molecules (the validator's own checks protect
 * this path). Every high-level operation goes through knishio_client_submit_molecule instead.
 *
 * @param client KnishIO client instance
 * @param molecule Molecule to propose (hash generated; KNISHIO_ERROR_MOLECULAR_HASH_MISSING without one)
 * @param molecular_hash Output molecular hash (allocated, must be freed)
 * @return KNISHIO_SUCCESS when accepted, KNISHIO_ERROR_INVALID_RESPONSE when the validator rejected
 *         it, KNISHIO_ERROR_OUTCOME_UNKNOWN when its answer was lost (see operations/recovery.h),
 *         or the errors of knishio_client_submit_molecule for a molecule that was not executed
 */
knishio_error_t knishio_client_propose_molecule(
    knishio_client_t* client,
    knishio_molecule_t* molecule,
    char** molecular_hash
);

/**
 * @brief Check a signed molecule the SDK built, then submit it (contract 9.7)
 *
 * Runs knishio_molecule_check() on the molecule first. A molecule that fails its own check is
 * refused locally with that check's error (e.g. KNISHIO_ERROR_ATOMS_MISSING for a USER-signed
 * molecule without a ContinuID atom) and nothing is sent. Otherwise it is serialized as
 * {"molecule": ...} and sent once as `mutation`. Every high-level operation that builds its own
 * molecule submits through here.
 *
 * @param client KnishIO client instance
 * @param molecule Signed molecule (hash generated)
 * @param operation_name GraphQL operation name
 * @param mutation GraphQL mutation text taking $molecule: MoleculeInput! and selecting
 *        ProposeMolecule { molecularHash status reason }
 * @param response Output response (free with knishio_graphql_response_free); response->success is
 *        true when the molecule was accepted
 * @return KNISHIO_SUCCESS when the validator accepted or rejected the molecule;
 *         KNISHIO_ERROR_OUTCOME_UNKNOWN when its answer was lost or does not settle that (see
 *         operations/recovery.h). The molecule was not executed for any other error: the check's
 *         or transport's when it was not sent, KNISHIO_ERROR_UNAUTHENTICATED for HTTP 401 and 403,
 *         KNISHIO_ERROR_HTTP_REQUEST for 400, 404, 413 and 429 (the status goes to the global error
 *         handler). Then knishio_last_unexecuted_molecule() has the handle to send it with
 *         knishio_client_resubmit()
 */
knishio_error_t knishio_client_submit_molecule(
    knishio_client_t* client,
    const knishio_molecule_t* molecule,
    const char* operation_name,
    const char* mutation,
    knishio_graphql_response_t** response
);

/**
 * @brief Submit a GraphQL operation through a proper graphql client built from this client.
 * Builds a knishio_graphql_client_t (its own http_client to client->uri + the client's auth token),
 * executes the operation, and frees the graphql client. Replaces the unsafe
 * (knishio_graphql_client_t*)client cast in the create ops (the auth token now propagates).
 *
 * @param client KnishIO client instance (provides uri/cell_slug/auth_token)
 * @param operation GraphQL operation to execute
 * @param response Output response (allocated, free with knishio_graphql_response_free)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_execute_graphql(
    knishio_client_t* client,
    const knishio_graphql_operation_t* operation,
    knishio_graphql_response_t** response
);

/* PQ-transport (Phase E): ML-KEM CipherHash encrypted transport.
 * set_cipher_context supplies the validator's ML-KEM pubkey (base64) + the auth signing wallet (its
 * pubkey for hashShare + its raw private key for response decryption); set/switch_encryption toggle
 * the encrypted transport on the active session. Set once at auth. With a validator key pin
 * (knishio_client_set_validator_key_fingerprint), a key that is absent or does not match is
 * refused with KNISHIO_ERROR_AUTHORIZATION_REJECTED and no transport key is left stored. */
knishio_error_t knishio_client_set_cipher_context(knishio_client_t* client,
                                                  const char* server_pubkey_b64,
                                                  const knishio_wallet_t* source_wallet);
void knishio_client_set_encryption(knishio_client_t* client, bool encrypt);
void knishio_client_switch_encryption(knishio_client_t* client, bool encrypt);

/* Batch operations */

/**
 * @brief Query batch information
 * Equivalent to JavaScript: client.queryBatch({ batchId })
 * 
 * @param client KnishIO client instance
 * @param batch_id Batch ID to query
 * @param result Output batch data as JSON (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_query_batch(
    knishio_client_t* client,
    const char* batch_id,
    char** result
);

/**
 * @brief Query batch history
 * Equivalent to JavaScript: client.queryBatchHistory({ batchId })
 * 
 * @param client KnishIO client instance
 * @param batch_id Batch ID to query
 * @param result Output history as JSON (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_query_batch_history(
    knishio_client_t* client,
    const char* batch_id,
    char** result
);

/* Meta operations */

/**
 * @brief Create metadata
 * Equivalent to JavaScript: client.createMeta({ metaType, metaId, meta })
 * 
 * @param client KnishIO client instance
 * @param meta_type Metadata type
 * @param meta_id Metadata ID
 * @param meta Array of meta key-value pairs
 * @param meta_count Number of meta entries
 * @param molecular_hash Output molecular hash (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_create_meta(
    knishio_client_t* client,
    const char* meta_type,
    const char* meta_id,
    knishio_meta_t** meta,
    size_t meta_count,
    char** molecular_hash
);

/**
 * @brief Query metadata
 * Equivalent to JavaScript: client.queryMeta({ metaType, metaId })
 * 
 * @param client KnishIO client instance
 * @param meta_type Metadata type
 * @param meta_id Metadata ID (optional)
 * @param result Output meta as JSON (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_query_meta(
    knishio_client_t* client,
    const char* meta_type,
    const char* meta_id,
    char** result
);

/* Session operations */

/* Utility functions */

/**
 * @brief Execute raw GraphQL query
 * For advanced users needing custom queries
 * 
 * @param client KnishIO client instance
 * @param query GraphQL query string
 * @param variables Variables as JSON string (optional)
 * @param result Output result as JSON (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_execute_query(
    knishio_client_t* client,
    const char* query,
    const char* variables,
    char** result
);

/**
 * @brief Execute raw GraphQL mutation
 * For advanced users needing custom mutations
 * 
 * @param client KnishIO client instance
 * @param mutation GraphQL mutation string
 * @param variables Variables as JSON string (optional)
 * @param result Output result as JSON (allocated, must be freed)
 * @return KNISHIO_SUCCESS on success, error code on failure
 */
knishio_error_t knishio_client_execute_mutation(
    knishio_client_t* client,
    const char* mutation,
    const char* variables,
    char** result
);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_CLIENT_OPS_H */
