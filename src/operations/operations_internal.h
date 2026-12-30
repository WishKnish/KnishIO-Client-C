/**
 * @file operations/operations_internal.h
 * @brief Helpers shared by the operation sources (not installed, not public API)
 */
#ifndef KNISHIO_OPERATIONS_INTERNAL_H
#define KNISHIO_OPERATIONS_INTERNAL_H

#include "knishio/error.h"
#include "knishio/crypto/mlkem.h"
#include "../proposal_internal.h"  /* knishio_client_sign_molecule, knishio_client_propose_signed */

typedef struct knishio_client knishio_client_t;
typedef struct knishio_wallet knishio_wallet_t;

/**
 * @brief Resolve the wallet an operation spends from
 *
 * USER ContinuID (client secret + bundle) -> Balance(bundle, token, type) -> a source wallet
 * re-derived at that position (so it can sign) carrying the balance, batchId and token units.
 * type NULL selects the regular wallet, "buffer" the buffer wallet (validator 0.6.1). On
 * success the caller owns *out_user and *out_source; on failure both are NULL. No wallet of
 * that type -> KNISHIO_ERROR_BALANCE_INSUFFICIENT.
 */
knishio_error_t knishio_resolve_funded_source(
    knishio_client_t* client,
    const char* token,
    const char* type,
    knishio_wallet_t** out_user,
    knishio_wallet_t** out_source
);

/**
 * @brief OTS version of one of this client's own wallets returned by the ledger
 *
 * Without a position or an address: the client's version. Otherwise the version at which
 * `secret` derives `address` at (token, position), trying the client's version first. When
 * neither version derives it, "KnishIO: wallet <address> is not derived from this secret at
 * position <position> under OTS version 1 or 2." goes to the global error handler and the
 * result is KNISHIO_ERROR_WALLET_MISMATCH.
 */
knishio_error_t knishio_client_bind_own_wallet_ots_version(
    const knishio_client_t* client,
    const char* secret,
    const char* token,
    const char* position,
    const char* address,
    int* ots_version
);

/**
 * @brief Re-derive one of this client's own ledger wallets (a signing key at `position`) at the
 *        OTS version knishio_client_bind_own_wallet_ots_version() binds; errors as there
 */
knishio_error_t knishio_client_own_wallet_at(
    const knishio_client_t* client,
    const char* secret,
    const char* token,
    const char* position,
    const char* address,
    knishio_wallet_t** wallet
);

/**
 * @brief The wallet at the ContinuID pointer of `secret`'s bundle, as a signing key for `token`
 *
 * *head is NULL with KNISHIO_SUCCESS only when the validator answers with an explicit null: the
 * bundle has not written yet. Every other reply that is not a USER wallet of this secret is an
 * error, and so is a transport failure; the caller must then sign nothing.
 */
knishio_error_t knishio_client_continuid_head(
    knishio_client_t* client,
    const char* secret,
    const char* token,
    knishio_wallet_t** head
);

/**
 * @brief OTS version of the wallets a molecule creates for its signer (the USER ContinuID
 *        remainder, token remainders, the deposit buffer): the higher of the source wallet's
 *        version (0 counts as 1) and the client's configured version
 */
int knishio_client_successor_ots_version(const knishio_client_t* client, int source_ots_version);

/**
 * @brief The client's canonical (64-hex) bundle hash, from its secret alone (no ledger query);
 *        the caller frees *bundle
 */
knishio_error_t knishio_client_own_bundle(knishio_client_t* client, char** bundle);

/**
 * @brief The client's ML-KEM parameter set, for every wallet the client builds
 *        (knishio_wallet_create_with_mlkem_param); 1024 for a NULL client
 */
knishio_mlkem_param_t knishio_client_mlkem_param(const knishio_client_t* client);

/**
 * @brief True when a validator key fingerprint is pinned (knishio_client_set_validator_key_fingerprint),
 *        so a sign-in that returns no validator key must still reach knishio_client_set_cipher_context
 *        to be refused
 */
bool knishio_client_has_validator_key_pin(const knishio_client_t* client);

typedef struct knishio_molecule knishio_molecule_t;
typedef struct knishio_graphql_response knishio_graphql_response_t;

/**
 * @brief JS createMolecule(): the USER source wallet at the bundle's ContinuID head, a USER
 *        remainder at a fresh position (successor OTS version) and a molecule on them with the
 *        client's cell slug. On success the caller frees *molecule (knishio_molecule_free_deep,
 *        which leaves the wallets) and both wallets; on failure all three are NULL.
 */
knishio_error_t knishio_client_continuid_molecule(
    knishio_client_t* client,
    knishio_wallet_t** source,
    knishio_wallet_t** remainder,
    knishio_molecule_t** molecule
);

/**
 * @brief Hash, sign (compressed OTS, the source's bundle) and submit a built molecule through
 *        knishio_client_submit_molecule (which runs knishio_molecule_check first)
 */
knishio_error_t knishio_client_sign_and_submit(
    knishio_client_t* client,
    knishio_molecule_t* molecule,
    const knishio_wallet_t* source,
    const char* operation_name,
    const char* mutation,
    knishio_graphql_response_t** response
);

#endif /* KNISHIO_OPERATIONS_INTERNAL_H */
