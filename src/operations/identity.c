/**
 * @file operations/identity.c
 * @brief Identity operations implementation for KnishIO C SDK
 */

#include "knishio/knishio.h"
#include "knishio/operations/identity.h"
#include "knishio/operations/wallet.h"
#include "knishio/client_ops.h"
#include "knishio/wallet.h"
#include "knishio/graphql.h"
#include "knishio/json.h"
#include "knishio/json/builder.h"
#include "knishio/json/parser.h"
#include "operations_internal.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* CreateIdentifier GraphQL mutation template */
static const char* CREATE_IDENTIFIER_MUTATION = 
    "mutation CreateIdentifier($molecule: MoleculeInput!) {"
    "  ProposeMolecule(molecule: $molecule) {"
    "    molecularHash"
    "    status"
    "    reason"
    "    payload"
    "    createdAt"
    "  }"
    "}";

/* ClaimShadowWallet GraphQL mutation template */
static const char* CLAIM_SHADOW_WALLET_MUTATION =
    "mutation ClaimShadowWallet($molecule: MoleculeInput!) {"
    "  ProposeMolecule(molecule: $molecule) {"
    "    molecularHash"
    "    status"
    "    reason"
    "    payload"
    "    createdAt"
    "  }"
    "}";

/* Create identity identifier: a C-atom (metaType "identifier", meta [code, hash of the trimmed
 * contact]) + ContinuID I-atom signed from the USER ContinuID wallet (JS createIdentifier ->
 * initIdentifierCreation), checked before it is sent. */
knishio_error_t knishio_client_create_identifier(
    knishio_client_t* client,
    const knishio_create_identifier_params_t* params,
    knishio_create_identifier_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    if (!params->type || !params->contact || !params->code) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    knishio_wallet_t* source = NULL;
    knishio_wallet_t* remainder = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_continuid_molecule(client, &source, &remainder, &molecule);
    if (error == KNISHIO_SUCCESS) {
        error = knishio_molecule_init_identifier_creation(molecule, params->type, params->contact, params->code);
    }
    if (error == KNISHIO_SUCCESS) {
        error = knishio_client_sign_and_submit(client, molecule, source, "CreateIdentifier",
                                               CREATE_IDENTIFIER_MUTATION, &response);
    }

    knishio_create_identifier_result_t* identifier_result = NULL;
    if (error == KNISHIO_SUCCESS) {
        identifier_result = knishio_calloc(1, sizeof(knishio_create_identifier_result_t));
        if (!identifier_result) {
            error = KNISHIO_ERROR_MEMORY;
        }
    }
    if (error == KNISHIO_SUCCESS) {
        if (response->data && response->success) {
            identifier_result->success = true;
            identifier_result->response = knishio_strdup(response->data);
            identifier_result->molecular_hash = knishio_strdup(
                response->molecular_hash ? response->molecular_hash : molecule->molecular_hash);
        } else {
            identifier_result->success = false;
            identifier_result->error_message = knishio_strdup(response->errors ? response->errors : "Identifier creation failed");
        }
        *result = identifier_result;
    }

    if (response) knishio_graphql_response_free(response);
    knishio_molecule_free_deep(molecule);
    knishio_wallet_free(source);
    knishio_wallet_free(remainder);
    return error;
}

/* Claim individual shadow wallet */
knishio_error_t knishio_client_claim_shadow_wallet(
    knishio_client_t* client,
    const knishio_claim_shadow_wallet_params_t* params,
    knishio_claim_shadow_wallet_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    if (!params->token) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    /* No batch id given: claim the first SHADOW wallet queryWallets(token) lists (JS
     * claimShadowWallet, contract 11.2b). The validator rejects a claim without a batch id. */
    char* resolved_batch_id = NULL;
    if (!params->batch_id) {
        knishio_wallet_list_params_t wallet_params = { .bundle = NULL, .token = params->token, .include_shadow = true };
        knishio_wallet_list_result_t* wallets = NULL;
        knishio_error_t list_error = knishio_client_query_wallets(client, &wallet_params, &wallets);
        if (list_error != KNISHIO_SUCCESS) {
            return list_error;
        }
        for (size_t i = 0; wallets && wallets->success && i < wallets->wallet_count; i++) {
            const knishio_wallet_t* w = wallets->wallets[i];
            if (w && w->is_shadow && w->batch_id && w->batch_id[0]) {
                resolved_batch_id = knishio_strdup(w->batch_id);
                break;
            }
        }
        knishio_wallet_list_result_free(wallets);
        if (!resolved_batch_id) {
            return KNISHIO_ERROR_WALLET_SHADOW;  /* no shadow wallet for this token */
        }
    }
    const char* batch_id = params->batch_id ? params->batch_id : resolved_batch_id;
    
    /* Cycle 39 (slice 1): build the PARITY-CORRECT shadow-wallet-claim molecule (C-atom 'wallet'
     * with meta [shadowWalletClaim, then the 7 prefixed wallet* keys] + a ContinuID I-atom) via
     * knishio_molecule_init_shadow_wallet_claim, signed, on a REAL client-secret-derived source
     * wallet. Live submission + auth = next slice. Replaces the prior hand-crafted molecule-JSON
     * string (placeholder secret + zeroed positions + divergent shape). */
    knishio_wallet_t* source = NULL;
    knishio_wallet_t* claim_wallet = NULL;
    knishio_wallet_t* remainder = NULL;
    char* remainder_position = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;
    knishio_claim_shadow_wallet_result_t* claim_result = NULL;

    /* Source wallet at the bundle's LIVE on-ledger ContinuID position (slice 2c). */
    knishio_error_t error = knishio_client_get_source_wallet_continuid(
        (knishio_client_t*)client, "USER", &source
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* The wallet the shadow balance is claimed into: a fresh position for the caller's token,
     * carrying the shadow wallet's batch id on walletBatchId (JS: Wallet.create({ secret, token,
     * batchId })). */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&claim_wallet, source->secret, params->token, remainder_position,
                                                   knishio_client_get_ots_version(client),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    knishio_free(remainder_position);
    remainder_position = NULL;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    if (!claim_wallet->batch_id) {
        claim_wallet->batch_id = knishio_strdup(batch_id);
    }

    /* Remainder (ContinuID I-atom) at a FRESH random position — the bundle's NEXT chain head. */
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

    error = knishio_molecule_create(
        &molecule, source->secret, source->bundle_hash, source, remainder,
        knishio_client_get_cell_slug((knishio_client_t*)client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    error = knishio_molecule_init_shadow_wallet_claim(molecule, claim_wallet);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* Hash + sign (real timestamps — live op). */
    error = knishio_molecule_generate_hash(molecule);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_client_sign_molecule(client, molecule, source->bundle_hash);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* Check (contract 9.7) + submit. */
    error = knishio_client_submit_molecule(client, molecule, "ClaimShadowWallet",
                                           CLAIM_SHADOW_WALLET_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* Create result structure */
    claim_result = knishio_calloc(1, sizeof(knishio_claim_shadow_wallet_result_t));
    if (!claim_result) {
        error = KNISHIO_ERROR_MEMORY;
        goto cleanup;
    }

    if (response->data && response->success) {
        claim_result->success = true;
        claim_result->response = knishio_strdup(response->data);

        /* Parse molecular hash from GraphQL response */
        knishio_json_t* json_root = knishio_json_parse(response->data, NULL);
        if (json_root) {
            const char* molecular_hash = knishio_json_get_string_path(json_root, "data.ProposeMolecule.molecularHash");
            if (molecular_hash && strlen(molecular_hash) > 0) {
                claim_result->molecular_hash = knishio_strdup(molecular_hash);
            } else if (molecule->molecular_hash) {
                claim_result->molecular_hash = knishio_strdup(molecule->molecular_hash);
            }
            knishio_json_free(json_root);
        } else if (molecule->molecular_hash) {
            claim_result->molecular_hash = knishio_strdup(molecule->molecular_hash);
        }
    } else {
        claim_result->success = false;
        claim_result->error_message = knishio_strdup(response->errors ? response->errors : "Shadow wallet claim failed");
    }

    *result = claim_result;
    error = KNISHIO_SUCCESS;

cleanup:
    if (response) knishio_graphql_response_free(response);
    knishio_free(resolved_batch_id);
    if (remainder_position) knishio_free(remainder_position);
    knishio_molecule_free_deep(molecule);  /* the molecule owns the C and I atoms it built */
    if (source) knishio_wallet_free(source);
    if (claim_wallet) knishio_wallet_free(claim_wallet);
    if (remainder) knishio_wallet_free(remainder);
    return error;
}

/* Claim all shadow wallets for token */
knishio_error_t knishio_client_claim_shadow_wallets(
    knishio_client_t* client,
    const knishio_claim_shadow_wallets_params_t* params,
    knishio_claim_shadow_wallets_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    if (!params->token) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* First, query wallets to get shadow wallets */
    knishio_wallet_list_params_t wallet_params = {
        .bundle = NULL, /* Use client bundle */
        .token = params->token,
        .include_shadow = true
    };
    
    knishio_wallet_list_result_t* wallet_list = NULL;
    knishio_error_t error = knishio_client_query_wallets(client, &wallet_params, &wallet_list);
    
    if (error != KNISHIO_SUCCESS || !wallet_list || !wallet_list->success) {
        return error == KNISHIO_SUCCESS ? KNISHIO_ERROR_INVALID_RESPONSE : error;
    }
    
    /* Parse wallet list and filter for shadow wallets following 2025 C17 best practices */
    size_t shadow_wallet_count = 0;
    knishio_wallet_t** shadow_wallets = NULL;
    
    /* Filter shadow wallets from wallet list */
    if (wallet_list->wallets && wallet_list->wallet_count > 0) {
        for (size_t i = 0; i < wallet_list->wallet_count; i++) {
            if (wallet_list->wallets[i] && wallet_list->wallets[i]->is_shadow) {
                shadow_wallet_count++;
            }
        }
        
        if (shadow_wallet_count > 0) {
            shadow_wallets = malloc(sizeof(knishio_wallet_t*) * shadow_wallet_count);
            if (shadow_wallets) {
                size_t shadow_index = 0;
                for (size_t i = 0; i < wallet_list->wallet_count; i++) {
                    if (wallet_list->wallets[i] && wallet_list->wallets[i]->is_shadow) {
                        shadow_wallets[shadow_index] = wallet_list->wallets[i];
                        shadow_index++;
                    }
                }
            } else {
                knishio_wallet_list_result_free(wallet_list);
                return KNISHIO_ERROR_MEMORY;
            }
        }
    }
    
    /* Create result structure */
    knishio_claim_shadow_wallets_result_t* claim_result = calloc(1, sizeof(knishio_claim_shadow_wallets_result_t));
    if (!claim_result) {
        if (shadow_wallets) free(shadow_wallets);
        knishio_wallet_list_result_free(wallet_list);
        return KNISHIO_ERROR_MEMORY;
    }
    
    /* Process shadow wallets if found. An error ends the batch: the next claim would have to read
     * and sign from the same ContinuID head. The claims made before it are still reported. */
    if (shadow_wallet_count > 0) {
        claim_result->results = calloc(shadow_wallet_count, sizeof(knishio_claim_shadow_wallet_result_t*));
        if (!claim_result->results) {
            free(shadow_wallets);
            free(claim_result);
            knishio_wallet_list_result_free(wallet_list);
            return KNISHIO_ERROR_MEMORY;
        }
        
        bool all_successful = true;
        for (size_t i = 0; error == KNISHIO_SUCCESS && i < shadow_wallet_count; i++) {
            knishio_claim_shadow_wallet_params_t claim_params = {
                .token = params->token,
                .batch_id = shadow_wallets[i]->batch_id
            };
    
            error = knishio_client_claim_shadow_wallet(client, &claim_params, &claim_result->results[i]);
            if (error != KNISHIO_SUCCESS) {
                all_successful = false;
            } else {
                claim_result->result_count++;
                all_successful = all_successful && claim_result->results[i]->success;
            }
        }
        
        claim_result->success = all_successful;
        if (!all_successful) {
            claim_result->error_message = knishio_strdup("One or more shadow wallet claims failed");
        }
    } else {
        claim_result->result_count = 0;
        claim_result->results = NULL;
        claim_result->success = true;
    }
    
    if (shadow_wallets) free(shadow_wallets);
    
    knishio_wallet_list_result_free(wallet_list);
    *result = claim_result;
    return error;
}

/* Free identifier creation result */
void knishio_create_identifier_result_free(knishio_create_identifier_result_t* result) {
    if (!result) return;
    
    if (result->molecular_hash) knishio_free(result->molecular_hash);
    if (result->response) knishio_free(result->response);
    if (result->error_message) knishio_free(result->error_message);
    knishio_free(result);
}

/* Free shadow wallet claim result */
void knishio_claim_shadow_wallet_result_free(knishio_claim_shadow_wallet_result_t* result) {
    if (!result) return;
    
    if (result->molecular_hash) knishio_free(result->molecular_hash);
    if (result->response) knishio_free(result->response);
    if (result->error_message) knishio_free(result->error_message);
    knishio_free(result);
}

/* Free shadow wallets claim result */
void knishio_claim_shadow_wallets_result_free(knishio_claim_shadow_wallets_result_t* result) {
    if (!result) return;
    
    if (result->results) {
        for (size_t i = 0; i < result->result_count; i++) {
            knishio_claim_shadow_wallet_result_free(result->results[i]);
        }
        knishio_free(result->results);
    }
    
    if (result->error_message) knishio_free(result->error_message);
    knishio_free(result);
}