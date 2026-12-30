/**
 * @file client_ops.c
 * @brief Unified client operations implementation for KnishIO C SDK
 * 
 * Implements high-level operations matching JavaScript SDK functionality.
 */

#include "knishio/knishio.h"
#include "knishio/client_ops.h"
#include "knishio/operations/transfer.h"
#include "knishio/operations/wallet.h"
#include "knishio/operations/token.h"
#include "knishio/operations/auth.h"
#include "knishio/graphql.h"
#include "knishio/auth_token.h"
#include "knishio/crypto/shake256.h"
#include "client_internal.h"
#include "knishio/utils/memory.h"
#include "knishio/utils/logging.h"
#include "knishio/storage/provider.h"
#include "knishio/error/context.h"
#include "operations/operations_internal.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include <cjson/cJSON.h>

/* GraphQL variables {"k1":v1[,"k2":v2]} built with cJSON (escaped, sized to fit); a NULL value
 * or key is left out. Caller frees with cJSON_free; NULL on allocation failure. */
static char* string_variables(const char* k1, const char* v1, const char* k2, const char* v2) {
    cJSON* vars = cJSON_CreateObject();
    bool ok = vars
        && (!k1 || !v1 || cJSON_AddStringToObject(vars, k1, v1))
        && (!k2 || !v2 || cJSON_AddStringToObject(vars, k2, v2));
    char* text = ok ? cJSON_PrintUnformatted(vars) : NULL;
    cJSON_Delete(vars);
    return text;
}

static void client_clear_storage_options(knishio_client_t* client) {
    if (!client) return;
    if (client->auth_state.storage_label) {
        free(client->auth_state.storage_label);
        client->auth_state.storage_label = NULL;
    }
    if (client->auth_state.storage_passphrase) {
        knishio_secure_free(client->auth_state.storage_passphrase, strlen(client->auth_state.storage_passphrase));
        client->auth_state.storage_passphrase = NULL;
    }
    if (client->auth_state.storage_recovery_passphrase) {
        knishio_secure_free(client->auth_state.storage_recovery_passphrase, strlen(client->auth_state.storage_recovery_passphrase));
        client->auth_state.storage_recovery_passphrase = NULL;
    }
    client->auth_state.storage_allow_unrecoverable = false;
}

static void client_storage_options(const knishio_client_t* client, knishio_storage_options_t* out) {
    knishio_storage_options_init(out);
    if (!client) return;
    out->label = client->auth_state.storage_label;
    out->passphrase = client->auth_state.storage_passphrase;
    out->recovery_passphrase = client->auth_state.storage_recovery_passphrase;
    out->allow_unrecoverable = client->auth_state.storage_allow_unrecoverable;
}

/* Generate canonical 64-char bundle hash from secret using SHAKE256 (256 bits = 64 hex chars, matching JS/cross-SDK) */
static char* knishio_generate_simple_bundle_hash(const char* secret) {
    if (!secret) {
        return NULL;
    }
    
    char* bundle_hash = NULL;
    bool result = knishio_shake256_hash(secret, 256, &bundle_hash);
    if (!result || !bundle_hash) {
        return NULL;
    }
    
    return bundle_hash;
}
static knishio_error_t client_store_secret(knishio_client_t* client, const char* secret) {
    if (!client || !secret) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    char* bundle = knishio_generate_simple_bundle_hash(secret);
    if (!bundle) {
        return KNISHIO_ERROR_CRYPTO;
    }

    if (client->auth_state.secret_storage) {
        knishio_storage_options_t opts;
        client_storage_options(client, &opts);

        knishio_error_t err = client->auth_state.secret_storage->store_secret(
            client->auth_state.secret_storage,
            bundle,
            secret,
            strlen(secret),
            &opts
        );
        if (err != KNISHIO_SUCCESS) {
            free(bundle);
            return err;
        }

        /* Success: replace bundle_hash, and do not retain cleartext */
        if (client->auth_state.bundle_hash) {
            free(client->auth_state.bundle_hash);
        }
        client->auth_state.bundle_hash = bundle;

        if (client->auth_state.secret) {
            knishio_secure_free(client->auth_state.secret, strlen(client->auth_state.secret));
            client->auth_state.secret = NULL;
        }
    } else {
        if (client->auth_state.bundle_hash) {
            free(client->auth_state.bundle_hash);
        }
        client->auth_state.bundle_hash = bundle;

        if (client->auth_state.secret) {
            knishio_secure_free(client->auth_state.secret, strlen(client->auth_state.secret));
        }
        client->auth_state.secret = knishio_strdup(secret);
        if (!client->auth_state.secret) {
            return KNISHIO_ERROR_MEMORY;
        }
    }

    return KNISHIO_SUCCESS;
}

static knishio_error_t client_resolve_secret(
    knishio_client_t* client,
    char** secret_out,
    size_t* len_out,
    bool* owned_out
) {
    if (!client || !secret_out || !len_out || !owned_out) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    *secret_out = NULL;
    *len_out = 0;
    *owned_out = false;

    if (client->auth_state.secret) {
        *secret_out = client->auth_state.secret;
        *len_out = strlen(client->auth_state.secret);
        *owned_out = false;
        return KNISHIO_SUCCESS;
    }

    if (client->auth_state.secret_storage && client->auth_state.bundle_hash) {
        knishio_storage_options_t opts;
        client_storage_options(client, &opts);

        char* plaintext = NULL;
        size_t plaintext_len = 0;
        knishio_error_t err = client->auth_state.secret_storage->retrieve_secret(
            client->auth_state.secret_storage,
            client->auth_state.bundle_hash,
            &opts,
            &plaintext,
            &plaintext_len
        );
        if (err != KNISHIO_SUCCESS) {
            return err;
        }
        if (!plaintext) {
            return KNISHIO_ERROR_INVALID_STATE;
        }
        *secret_out = plaintext;
        *len_out = plaintext_len;
        *owned_out = true;
        return KNISHIO_SUCCESS;
    }

    return KNISHIO_ERROR_INVALID_STATE;
}

static void client_release_secret(char* secret, size_t len, bool owned) {
    if (owned && secret) {
        knishio_secure_free(secret, len);
    }
}


/* Authenticate with profile credentials: store the secret, build + submit a U-isotope auth
 * molecule, and set the resulting bundle-scoped JWT as the client auth token (mirrors JS
 * requestAuthToken -> requestProfileAuthToken). */
knishio_error_t knishio_client_authenticate(
    knishio_client_t* client,
    const char* secret,
    bool encrypt
) {
    if (!client || !secret) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    /* Store secret on client (auto-stores to provider if attached) */
    knishio_error_t store_err = client_store_secret(client, secret);
    if (store_err != KNISHIO_SUCCESS) {
        return store_err;
    }

    knishio_request_profile_auth_token_params_t params = {
        .secret = secret,
        .encrypt = encrypt
    };
    knishio_request_profile_auth_token_result_t* result = NULL;
    knishio_error_t error = knishio_client_request_profile_auth_token(client, &params, &result);

    bool authorized = (error == KNISHIO_SUCCESS && result && result->success && result->token);
    if (result) {
        knishio_request_profile_auth_token_result_free(result);
    }
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    return authorized ? KNISHIO_SUCCESS : KNISHIO_ERROR_AUTHORIZATION_REJECTED;
}

knishio_error_t knishio_client_configure_auth(
    knishio_client_t* client,
    const knishio_client_auth_config_t* config
) {
    if (!client) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (config && config->secret) {
        return client_store_secret(client, config->secret);
    }
    return KNISHIO_SUCCESS;
}

/* Initialize client with authentication */
knishio_error_t knishio_client_init_authenticated(
    knishio_client_t** client,
    const char* uri,
    const char* secret,
    const char* cell_slug
) {
    if (!client || !uri || !secret) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Create client configuration */
    knishio_client_config_t config = {
        .uri = uri,
        .cell_slug = cell_slug,
        .client = NULL,
        .socket = NULL,
        .server_sdk_version = 4,
        .logging = false
    };
    
    /* Create client */
    knishio_error_t error = knishio_client_create(client, &config);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Set secret */
    error = knishio_client_set_secret(*client, secret);
    if (error != KNISHIO_SUCCESS) {
        knishio_client_destroy(*client);
        *client = NULL;
        return error;
    }
    
    /* Authenticate with profile credentials using the new auth system */
    error = knishio_client_authenticate(*client, secret, false);
    if (error != KNISHIO_SUCCESS) {
        knishio_client_destroy(*client);
        *client = NULL;
        return error;
    }
    
    return KNISHIO_SUCCESS;
}

/* Get client bundle hash */
const char* knishio_client_get_bundle(knishio_client_t* client) {
    if (!client) {
        return NULL;
    }
    return client->auth_state.bundle_hash;
}

/* Set client secret */
knishio_error_t knishio_client_set_secret(
    knishio_client_t* client,
    const char* secret
) {
    if (!client || !secret) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    return client_store_secret(client, secret);
}

knishio_error_t knishio_client_set_secret_storage(
    knishio_client_t* client,
    knishio_secret_storage_provider_t* provider,
    const char* bundle_hash,
    const knishio_storage_options_t* options
) {
    if (!client) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (bundle_hash && bundle_hash[0] == '\0') {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    client_clear_storage_options(client);
    client->auth_state.secret_storage = provider;

    if (options) {
        if (options->label) {
            client->auth_state.storage_label = knishio_strdup(options->label);
        }
        if (options->passphrase) {
            client->auth_state.storage_passphrase = knishio_strdup(options->passphrase);
        }
        if (options->recovery_passphrase) {
            client->auth_state.storage_recovery_passphrase = knishio_strdup(options->recovery_passphrase);
        }
        client->auth_state.storage_allow_unrecoverable = options->allow_unrecoverable;
    }

    if (bundle_hash) {
        if (client->auth_state.bundle_hash) {
            free(client->auth_state.bundle_hash);
        }
        client->auth_state.bundle_hash = knishio_strdup(bundle_hash);
    }

    /* If client currently holds cleartext secret and provider is attached, store into provider and drop cleartext */
    if (provider && client->auth_state.secret) {
        char* current_secret = client->auth_state.secret;
        client->auth_state.secret = NULL;  /* prevent double-free during client_store_secret */
        knishio_error_t err = client_store_secret(client, current_secret);
        if (err != KNISHIO_SUCCESS) {
            client->auth_state.secret = current_secret;
            return err;
        }
        knishio_secure_free(current_secret, strlen(current_secret));
    }

    return KNISHIO_SUCCESS;
}

knishio_secret_storage_provider_t* knishio_client_get_secret_storage(const knishio_client_t* client) {
    if (!client) {
        return NULL;
    }
    return client->auth_state.secret_storage;
}

knishio_error_t knishio_client_retrieve_secret(
    knishio_client_t* client,
    char** secret_out,
    size_t* secret_len_out
) {
    if (!client || !secret_out || !secret_len_out) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    char* resolved = NULL;
    size_t len = 0;
    bool owned = false;
    knishio_error_t err = client_resolve_secret(client, &resolved, &len, &owned);
    if (err != KNISHIO_SUCCESS) {
        return err;
    }

    if (owned) {
        *secret_out = resolved;
        *secret_len_out = len;
    } else {
        *secret_out = knishio_strdup(resolved);
        if (!*secret_out) {
            return KNISHIO_ERROR_MEMORY;
        }
        *secret_len_out = len;
    }

    return KNISHIO_SUCCESS;
}

/* A wallet for `token` at a fresh random position, at the client's OTS version. */
static knishio_error_t create_fresh_wallet(const knishio_client_t* client, const char* secret, const char* token,
                                           knishio_wallet_t** wallet) {
    char* position = NULL;
    const bool created = knishio_generate_position(&position)
        && knishio_wallet_create_with_mlkem_param(wallet, secret, token, position,
                                                  knishio_client_get_ots_version(client),
                                                  knishio_client_mlkem_param(client));
    knishio_free(position);
    return created ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
}

/* Get source wallet for operations — derives a REAL wallet from the client's active
 * secret (resolved from in-memory cleartext or unwrapped JIT from secret_storage). The returned
 * wallet carries secret/position/address/bundle, so callers can build recipient/remainder wallets
 * from wallet->secret and sign molecules.
 *
 * No ledger is read: the position is fresh and random, so signing with the wallet never repeats a
 * one-time key. knishio_client_get_source_wallet_continuid gives the wallet writes are signed with. */
knishio_error_t knishio_client_get_source_wallet(
    knishio_client_t* client,
    const char* token,
    knishio_wallet_t** wallet
) {
    if (!client || !wallet) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    char* secret = NULL;
    size_t secret_len = 0;
    bool owned = false;
    knishio_error_t err = client_resolve_secret(client, &secret, &secret_len, &owned);
    if (err != KNISHIO_SUCCESS) {
        return err;
    }

    /* No ledger wallet to inherit from: a new key at the client's OTS version. */
    knishio_error_t result = create_fresh_wallet(client, secret, token ? token : "USER", wallet);

    client_release_secret(secret, secret_len, owned);
    return result;
}

knishio_error_t knishio_client_continuid_head(
    knishio_client_t* client,
    const char* secret,
    const char* token,
    knishio_wallet_t** head
) {
    if (!client || !secret || !token || !head) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *head = NULL;

    char* bundle = NULL;
    if (!knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        return KNISHIO_ERROR_CRYPTO;
    }
    knishio_continuId_result_t* cid = NULL;
    knishio_error_t error = knishio_client_query_continuId(client, bundle, &cid);
    if (error == KNISHIO_SUCCESS && !cid->success) {
        knishio_log(KNISHIO_LOG_WARN, "ContinuID query failed, nothing is signed: %s", cid->error_message);
        error = KNISHIO_ERROR_INVALID_RESPONSE;
    }
    if (error == KNISHIO_SUCCESS && cid->wallet) {
        error = knishio_client_own_wallet_at(client, secret, token, cid->wallet->position,
                                             cid->wallet->address, head);
    }
    knishio_continuId_result_free(cid);
    knishio_free(bundle);
    return error;
}

/* Resolve the SIGNING source wallet at the bundle's live on-ledger ContinuID position (slice 2c,
 * mirrors JS getSourceWallet), at the OTS version its ledger address was derived at, so it binds to
 * the bundle's current chain head and passes the validator's ContinuID chain validation. A bundle
 * the validator reports no ContinuID for (an explicit null) starts at a fresh random position at
 * the client's OTS version. A failed read is an error: signing after one could use a one-time
 * position twice. */
knishio_error_t knishio_client_get_source_wallet_continuid(
    knishio_client_t* client,
    const char* token,
    knishio_wallet_t** wallet
) {
    if (!client || !wallet) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *wallet = NULL;

    char* secret = NULL;
    size_t secret_len = 0;
    bool owned = false;
    knishio_error_t err = client_resolve_secret(client, &secret, &secret_len, &owned);
    if (err != KNISHIO_SUCCESS) {
        return err;
    }

    const char* tok = token ? token : "USER";
    knishio_error_t error = knishio_client_continuid_head(client, secret, tok, wallet);
    if (error == KNISHIO_SUCCESS && !*wallet) {
        error = create_fresh_wallet(client, secret, tok, wallet);
    }
    client_release_secret(secret, secret_len, owned);
    return error;
}

knishio_error_t knishio_client_own_bundle(knishio_client_t* client, char** bundle) {
    if (!client || !bundle) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *bundle = NULL;
    char* secret = NULL;
    size_t secret_len = 0;
    bool owned = false;
    knishio_error_t err = client_resolve_secret(client, &secret, &secret_len, &owned);
    if (err != KNISHIO_SUCCESS) {
        return err;
    }
    err = knishio_generate_bundle_hash(secret, NULL, NULL, bundle) ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    client_release_secret(secret, secret_len, owned);
    return err;
}

knishio_error_t knishio_client_bind_own_wallet_ots_version(
    const knishio_client_t* client,
    const char* secret,
    const char* token,
    const char* position,
    const char* address,
    int* ots_version
) {
    if (!client || !secret || !ots_version) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    const int preferred = knishio_client_get_ots_version(client);
    if (!position || !position[0] || !address || !address[0]) {
        *ots_version = preferred;
        return KNISHIO_SUCCESS;
    }
    const int detected = knishio_detect_ots_version(secret, token, position, address, preferred);
    if (detected == 0) {
        const char* format =
            "KnishIO: wallet %s is not derived from this secret at position %s under OTS version 1 or 2.";
        const size_t length = strlen(format) + strlen(address) + strlen(position) + 1;
        char* message = knishio_malloc(length);
        if (message) {
            snprintf(message, length, format, address, position);
        }
        knishio_error_context_t* ctx = KNISHIO_ERROR_CREATE(KNISHIO_ERROR_WALLET_MISMATCH, message);
        knishio_trigger_error_handler(ctx);
        knishio_error_context_destroy(ctx);
        knishio_free(message);
        return KNISHIO_ERROR_WALLET_MISMATCH;
    }
    *ots_version = detected;
    return KNISHIO_SUCCESS;
}

knishio_error_t knishio_client_own_wallet_at(
    const knishio_client_t* client,
    const char* secret,
    const char* token,
    const char* position,
    const char* address,
    knishio_wallet_t** wallet
) {
    if (!wallet || !token || !position) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    int ots_version = KNISHIO_OTS_V1;
    knishio_error_t error = knishio_client_bind_own_wallet_ots_version(
        client, secret, token, position, address, &ots_version);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    return knishio_wallet_create_with_mlkem_param(wallet, secret, token, position, ots_version,
                                                  knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
}

int knishio_client_successor_ots_version(const knishio_client_t* client, int source_ots_version) {
    const int source = source_ots_version == KNISHIO_OTS_V2 ? KNISHIO_OTS_V2 : KNISHIO_OTS_V1;
    const int configured = knishio_client_get_ots_version(client);
    return source > configured ? source : configured;
}

/* Create and sign a molecule */
knishio_error_t knishio_client_create_molecule(
    knishio_client_t* client,
    knishio_wallet_t* source_wallet,
    const char* cell_slug,
    knishio_molecule_t** molecule
) {
    if (!client || !molecule) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Get wallet properties */
    const char* secret = source_wallet ? source_wallet->secret : NULL;
    const char* bundle = source_wallet ? source_wallet->bundle_hash : NULL;
    
    /* Create molecule */
    return knishio_molecule_create(
        molecule,
        secret,
        bundle,
        source_wallet,
        NULL,  /* remainder wallet */
        cell_slug,
        NULL   /* unversioned atoms (JS default serverSdkVersion 3) */
    );
}

/* Propose a molecule to the network */
knishio_error_t knishio_client_propose_molecule(
    knishio_client_t* client,
    knishio_molecule_t* molecule,
    char** molecular_hash
) {
    if (!client || !molecule || !molecular_hash) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *molecular_hash = NULL;

    /* camelCase response fields — the validator's MoleculeResponse exposes molecularHash, not
     * molecular_hash. */
    const char* mutation =
        "mutation ProposeMolecule($molecule: MoleculeInput!) {"
        "  ProposeMolecule(molecule: $molecule) {"
        "    molecularHash"
        "    status"
        "    reason"
        "    payload"
        "  }"
        "}";

    /* Submit through the client transport (auth token, TLS settings, CipherHash). */
    knishio_graphql_response_t* response = NULL;
    knishio_error_t error = knishio_client_propose_signed(client, molecule, "ProposeMolecule", mutation, true,
                                                          NULL, &response);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Extract molecular hash from response */
    if (response->success && response->molecular_hash) {
        *molecular_hash = knishio_strdup(response->molecular_hash);
    } else {
        *molecular_hash = NULL;
        error = KNISHIO_ERROR_INVALID_RESPONSE;
    }
    
    knishio_graphql_response_free(response);
    return error;
}

knishio_error_t knishio_client_submit_molecule(
    knishio_client_t* client,
    const knishio_molecule_t* molecule,
    const char* operation_name,
    const char* mutation,
    knishio_graphql_response_t** response
) {
    if (!client || !molecule || !operation_name || !mutation || !response) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *response = NULL;

    /* Contract 9.7: a molecule that fails the SDK's own check never leaves the client. */
    knishio_error_t error = knishio_molecule_check(molecule, NULL);
    if (error != KNISHIO_SUCCESS) {
        const knishio_error_t reserved = knishio_client_reserve_signed(client, molecule);
        return reserved == KNISHIO_ERROR_MEMORY ? reserved : error;
    }
    return knishio_client_propose_signed(client, molecule, operation_name, mutation, true, NULL, response);
}

knishio_error_t knishio_client_continuid_molecule(
    knishio_client_t* client,
    knishio_wallet_t** source,
    knishio_wallet_t** remainder,
    knishio_molecule_t** molecule
) {
    if (!client || !source || !remainder || !molecule) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *source = NULL;
    *remainder = NULL;
    *molecule = NULL;

    knishio_error_t error = knishio_client_get_source_wallet_continuid(client, "USER", source);
    char* position = NULL;
    if (error == KNISHIO_SUCCESS && !knishio_generate_position(&position)) {
        error = KNISHIO_ERROR_CRYPTO;
    }
    if (error == KNISHIO_SUCCESS
        && !knishio_wallet_create_with_mlkem_param(remainder, (*source)->secret, "USER", position,
                                                   knishio_client_successor_ots_version(client, (*source)->ots_version),
                                                   knishio_client_mlkem_param(client))) {
        error = KNISHIO_ERROR_CRYPTO;
    }
    knishio_free(position);
    if (error == KNISHIO_SUCCESS) {
        error = knishio_molecule_create(molecule, (*source)->secret, (*source)->bundle_hash, *source, *remainder,
                                        knishio_client_get_cell_slug(client), NULL);
    }
    if (error != KNISHIO_SUCCESS) {
        knishio_molecule_free_deep(*molecule);
        knishio_wallet_free(*remainder);
        knishio_wallet_free(*source);
        *molecule = NULL;
        *remainder = NULL;
        *source = NULL;
    }
    return error;
}

knishio_error_t knishio_client_sign_and_submit(
    knishio_client_t* client,
    knishio_molecule_t* molecule,
    const knishio_wallet_t* source,
    const char* operation_name,
    const char* mutation,
    knishio_graphql_response_t** response
) {
    if (!client || !molecule || !source || !response) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    knishio_error_t error = knishio_molecule_generate_hash(molecule);
    if (error == KNISHIO_SUCCESS) {
        error = knishio_client_sign_molecule(client, molecule, source->bundle_hash);
    }
    if (error == KNISHIO_SUCCESS) {
        error = knishio_client_submit_molecule(client, molecule, operation_name, mutation, response);
    }
    return error;
}

/* Query batch information */
knishio_error_t knishio_client_query_batch(
    knishio_client_t* client,
    const char* batch_id,
    char** result
) {
    if (!client || !batch_id || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Build query */
    const char* query = 
        "query QueryBatch($batchId: String!) {"
        "  Batch(batch_id: $batchId) {"
        "    batch_id"
        "    status"
        "    count"
        "    molecules {"
        "      molecular_hash"
        "      status"
        "    }"
        "  }"
        "}";
    
    char* variables = string_variables("batchId", batch_id, NULL, NULL);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }
    knishio_error_t error = knishio_client_execute_query(client, query, variables, result);
    cJSON_free(variables);
    return error;
}

/* Query batch history */
knishio_error_t knishio_client_query_batch_history(
    knishio_client_t* client,
    const char* batch_id,
    char** result
) {
    if (!client || !batch_id || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Build query */
    const char* query = 
        "query QueryBatchHistory($batchId: String!) {"
        "  BatchHistory(batch_id: $batchId) {"
        "    batch_id"
        "    history {"
        "      timestamp"
        "      status"
        "      molecular_hash"
        "    }"
        "  }"
        "}";
    
    char* variables = string_variables("batchId", batch_id, NULL, NULL);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }
    knishio_error_t error = knishio_client_execute_query(client, query, variables, result);
    cJSON_free(variables);
    return error;
}

/* Create metadata: an M atom signed by the USER wallet at the ContinuID pointer plus the
 * ContinuID I atom (JS createMeta -> initMeta), checked before it is sent. */
knishio_error_t knishio_client_create_meta(
    knishio_client_t* client,
    const char* meta_type,
    const char* meta_id,
    knishio_meta_t** meta,
    size_t meta_count,
    char** molecular_hash
) {
    if (!client || !meta_type || !molecular_hash || (meta_count > 0 && !meta)) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *molecular_hash = NULL;

    knishio_wallet_t* source = NULL;
    knishio_wallet_t* remainder = NULL;
    char* remainder_position = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;
    const char** keys = NULL;
    const char** vals = NULL;

    knishio_error_t error = knishio_client_get_source_wallet_continuid(client, "USER", &source);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, source->secret, "USER", remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_create(&molecule, source->secret, source->bundle_hash, source, remainder,
                                    knishio_client_get_cell_slug(client), NULL);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    if (meta_count > 0) {
        keys = knishio_calloc(meta_count, sizeof(*keys));
        vals = knishio_calloc(meta_count, sizeof(*vals));
        if (!keys || !vals) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        for (size_t i = 0; i < meta_count; i++) {
            keys[i] = meta[i] ? meta[i]->key : NULL;
            vals[i] = meta[i] ? meta[i]->value : NULL;
        }
    }
    error = knishio_molecule_init_meta(molecule, meta_type, meta_id ? meta_id : source->bundle_hash,
                                       keys, vals, meta_count);
    if (error == KNISHIO_SUCCESS) error = knishio_molecule_generate_hash(molecule);
    if (error == KNISHIO_SUCCESS) error = knishio_client_sign_molecule(client, molecule, source->bundle_hash);
    if (error == KNISHIO_SUCCESS) {
        error = knishio_client_submit_molecule(client, molecule, "CreateMeta",
            "mutation CreateMeta($molecule: MoleculeInput!) {"
            "  ProposeMolecule(molecule: $molecule) { molecularHash status reason payload }"
            "}", &response);
    }
    if (error == KNISHIO_SUCCESS) {
        if (response->success && response->molecular_hash) {
            *molecular_hash = knishio_strdup(response->molecular_hash);
        } else {
            error = KNISHIO_ERROR_INVALID_RESPONSE;
        }
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    knishio_free(keys);
    knishio_free(vals);
    if (molecule) knishio_molecule_free_deep(molecule);
    if (remainder_position) knishio_free(remainder_position);
    if (remainder) knishio_wallet_free(remainder);
    if (source) knishio_wallet_free(source);
    return error;
}

/* Query metadata */
knishio_error_t knishio_client_query_meta(
    knishio_client_t* client,
    const char* meta_type,
    const char* meta_id,
    char** result
) {
    if (!client || !meta_type || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Build query */
    const char* query = 
        "query QueryMeta($metaType: String!, $metaId: String) {"
        "  Meta(metaType: $metaType, metaId: $metaId) {"
        "    meta_type"
        "    meta_id"
        "    meta {"
        "      key"
        "      value"
        "    }"
        "  }"
        "}";
    
    char* variables = string_variables("metaType", meta_type, "metaId", meta_id);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }
    knishio_error_t error = knishio_client_execute_query(client, query, variables, result);
    cJSON_free(variables);
    return error;
}

/* Execute raw GraphQL query */
knishio_error_t knishio_client_execute_query(
    knishio_client_t* client,
    const char* query,
    const char* variables,
    char** result
) {
    if (!client || !query || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Execute query via GraphQL client */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "CustomQuery",
        .query = query,
        .variables_json = variables,
        .requires_auth = false,
        .is_mutation = false
    };
    
    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Return response data */
    if (response->success && response->data) {
        *result = knishio_strdup(response->data);
    } else {
        *result = NULL;
        error = KNISHIO_ERROR_INVALID_RESPONSE;
    }
    
    knishio_graphql_response_free(response);
    return error;
}

/* Execute raw GraphQL mutation */
knishio_error_t knishio_client_execute_mutation(
    knishio_client_t* client,
    const char* mutation,
    const char* variables,
    char** result
) {
    if (!client || !mutation || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Execute mutation via GraphQL client */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "CustomMutation",
        .query = mutation,
        .variables_json = variables,
        .requires_auth = true,
        .is_mutation = true
    };
    
    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Return response data */
    if (response->success && response->data) {
        *result = knishio_strdup(response->data);
    } else {
        *result = NULL;
        error = KNISHIO_ERROR_INVALID_RESPONSE;
    }
    
    knishio_graphql_response_free(response);
    return error;
}
