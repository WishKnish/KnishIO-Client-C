/**
 * @file operations/wallet.c
 * @brief Wallet operations implementation for KnishIO C SDK
 */

#include "knishio/knishio.h"
#include "knishio/operations/wallet.h"
#include "knishio/client_ops.h"
#include "knishio/graphql.h"
#include "knishio/json/parser.h"
#include "../token_unit_internal.h"  /* knishio_wallet_from_reply_json */
#include "operations_internal.h"

#include <cjson/cJSON.h>

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* CreateWallet GraphQL mutation template */
static const char* CREATE_WALLET_MUTATION =
    "mutation CreateWallet($molecule: MoleculeInput!) {"
    "  ProposeMolecule(molecule: $molecule) {"
    "    molecularHash"
    "    status"
    "    reason"
    "    payload"
    "  }"
    "}";

/* QueryWalletList GraphQL query template: the validator's SDK-compatible Wallet(bundleHash,
 * token) list (JS QueryWalletList). It lists shadow wallets too (isShadow = no address). */
static const char* QUERY_WALLET_LIST =
    "query QueryWalletList($bundleHash: String, $token: String) {"
    "  Wallet(bundleHash: $bundleHash, token: $token) {"
    "    address"
    "    bundleHash"
    "    tokenSlug"
    "    amount"
    "    position"
    "    batchId"
    "    characters"
    "    pubkey"
    "    isShadow"
    "    tokenUnits { id name metas }"
    "  }"
    "}";

/* QueryWalletBundle GraphQL query template */
static const char* QUERY_WALLET_BUNDLE = 
    "query QueryWalletBundle($bundle: String) {"
    "  WalletBundle(bundleHash: $bundle) {"
    "    bundleHash"
    "    wallets {"
    "      address"
    "      token"
    "      amount"
    "      position"
    "    }"
    "  }"
    "}";

/* QueryContinuId GraphQL query template */
static const char* QUERY_CONTINUID =
    "query QueryContinuId($bundle: String, $token: String) {"
    "  ContinuId(bundle: $bundle, token: $token) {"
    "    position"
    "    address"
    "    tokenSlug"
    "    bundleHash"
    "    pubkey"
    "    characters"
    "  }"
    "}";

/* Create a new wallet */
knishio_error_t knishio_client_create_wallet(
    knishio_client_t* client,
    const knishio_create_wallet_params_t* params,
    knishio_create_wallet_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Validate required parameters */
    if (!params->token) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Cycle 39 (slice 1): build the PARITY-CORRECT wallet-creation molecule (C-atom 'wallet' with
     * the 7 prefixed wallet* keys + a ContinuID I-atom) via knishio_molecule_init_wallet_creation,
     * signed, on a REAL client-secret-derived source wallet. Live submission + auth = next slice. */
    knishio_wallet_t* source = NULL;
    knishio_wallet_t* new_wallet = NULL;
    knishio_wallet_t* remainder = NULL;
    char* remainder_position = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;

    /* Source wallet at the bundle's LIVE on-ledger ContinuID position (slice 2c). */
    knishio_error_t error = knishio_client_get_source_wallet_continuid(
        (knishio_client_t*)client, "USER", &source
    );
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    /* The new wallet being defined: the caller's token + position, else a FRESH position (JS
     * Wallet.create; a fixed fallback collided with every other wallet created the same way). */
    if (params->position && strlen(params->position) == 64) {
        error = knishio_wallet_create_with_mlkem_param(&new_wallet, source->secret, params->token, params->position,
                                                       knishio_client_get_ots_version(client),
                                                       knishio_client_mlkem_param(client))
            ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    } else if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
    } else {
        error = knishio_wallet_create_with_mlkem_param(&new_wallet, source->secret, params->token, remainder_position,
                                                       knishio_client_get_ots_version(client),
                                                       knishio_client_mlkem_param(client))
            ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
        knishio_free(remainder_position);
        remainder_position = NULL;
    }
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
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

    error = knishio_molecule_init_wallet_creation(molecule, new_wallet, NULL, NULL, 0);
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
    error = knishio_client_submit_molecule(client, molecule, "CreateWallet", CREATE_WALLET_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* Build result */
    {
        knishio_create_wallet_result_t* res = knishio_calloc(1, sizeof(knishio_create_wallet_result_t));
        if (!res) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        if (response->success && response->molecular_hash) {
            res->success = true;
            res->wallet = new_wallet;  /* transfer ownership to the caller */
            new_wallet = NULL;         /* so cleanup below does not free it */
            res->molecular_hash = knishio_strdup(response->molecular_hash);
        } else {
            res->success = false;
            res->error_message = response->errors ?
                knishio_strdup(response->errors) :
                knishio_strdup("Wallet creation failed");
        }
        *result = res;
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    if (remainder_position) knishio_free(remainder_position);
    knishio_molecule_free_deep(molecule);  /* the molecule owns the C and I atoms it built */
    if (source) knishio_wallet_free(source);
    if (new_wallet) knishio_wallet_free(new_wallet);
    if (remainder) knishio_wallet_free(remainder);
    return error;
}

/* Query list of wallets (JS queryWallets): the bundle's wallets, optionally for one token. A
 * NULL bundle means the client's own (canonical 64-hex) bundle. */
knishio_error_t knishio_client_query_wallets(
    knishio_client_t* client,
    const knishio_wallet_list_params_t* params,
    knishio_wallet_list_result_t** result
) {
    if (!client || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *result = NULL;

    char* own_bundle = NULL;
    const char* bundle = params ? params->bundle : NULL;
    if (!bundle) {
        /* The client's own bundle from its secret alone: a bundle lookup reads no ledger wallet. */
        knishio_error_t id_error = knishio_client_own_bundle(client, &own_bundle);
        if (id_error != KNISHIO_SUCCESS) {
            return id_error;
        }
        if (!own_bundle) {
            return KNISHIO_ERROR_INVALID_STATE;
        }
        bundle = own_bundle;
    }

    cJSON* vars = cJSON_CreateObject();
    if (!vars) {
        knishio_free(own_bundle);
        return KNISHIO_ERROR_MEMORY;
    }
    cJSON_AddStringToObject(vars, "bundleHash", bundle);
    if (params && params->token) {
        cJSON_AddStringToObject(vars, "token", params->token);
    }
    char* variables = cJSON_PrintUnformatted(vars);
    cJSON_Delete(vars);
    knishio_free(own_bundle);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }

    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "QueryWalletList",
        .query = QUERY_WALLET_LIST,
        .variables_json = variables,
        .requires_auth = false,
        .is_mutation = false
    };
    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    cJSON_free(variables);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    knishio_wallet_list_result_t* res = knishio_calloc(1, sizeof(knishio_wallet_list_result_t));
    if (!res) {
        knishio_graphql_response_free(response);
        return KNISHIO_ERROR_MEMORY;
    }

    knishio_json_t* root = (response->success && response->data)
        ? knishio_json_parse(response->data, NULL) : NULL;
    knishio_json_t* list = root ? knishio_json_get_path(root, "data.Wallet") : NULL;
    if (list && knishio_json_get_type(list) == KNISHIO_JSON_ARRAY) {
        res->success = true;
        size_t n = knishio_json_array_size(list);
        res->wallets = n > 0 ? knishio_calloc(n, sizeof(knishio_wallet_t*)) : NULL;
        for (size_t i = 0; res->wallets && i < n; i++) {
            knishio_json_t* item = knishio_json_array_get(list, i);
            if (!item || knishio_json_get_type(item) != KNISHIO_JSON_OBJECT) {
                knishio_json_free(item);
                continue;
            }
            /* Shared Balance/Wallet parser: fields, amount, batchId, tokenUnits. A unit whose
             * metas are not JSON fails the whole query (JS createFromGraphQL throws). */
            knishio_wallet_t* w = NULL;
            if (knishio_wallet_from_reply_json(item, NULL, &w) == KNISHIO_ERROR_JSON_PARSE) {
                error = KNISHIO_ERROR_JSON_PARSE;
                knishio_json_free(item);
                break;
            }
            bool is_shadow = (w && w->address == NULL);
            knishio_json_get_bool_path(item, "isShadow", &is_shadow);
            knishio_json_free(item);
            if (!w) {
                continue;
            }
            w->is_shadow = is_shadow;
            if (w->is_shadow && params && !params->include_shadow) {
                knishio_wallet_free(w);
                continue;
            }
            res->wallets[res->wallet_count++] = w;
        }
    } else {
        res->success = false;
        res->error_message = knishio_strdup(response->errors ? response->errors : "Wallet list query failed");
    }
    if (list) knishio_json_free(list);
    if (root) knishio_json_free(root);

    knishio_graphql_response_free(response);
    if (error != KNISHIO_SUCCESS) {
        knishio_wallet_list_result_free(res);
        return error;
    }
    *result = res;
    return KNISHIO_SUCCESS;
}

/* Query wallet bundle */
knishio_error_t knishio_client_query_bundle(
    knishio_client_t* client,
    const char* bundle,
    knishio_wallet_list_result_t** result
) {
    if (!client || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Build variables (cJSON escapes the bundle; {} when it is absent) */
    cJSON* vars = cJSON_CreateObject();
    bool built = vars && (!bundle || cJSON_AddStringToObject(vars, "bundle", bundle));
    char* variables = built ? cJSON_PrintUnformatted(vars) : NULL;
    cJSON_Delete(vars);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }

    /* Execute query */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "QueryWalletBundle",
        .query = QUERY_WALLET_BUNDLE,
        .variables_json = variables,
        .requires_auth = false,
        .is_mutation = false
    };

    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    cJSON_free(variables);

    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Create result */
    knishio_wallet_list_result_t* res = knishio_calloc(1, sizeof(knishio_wallet_list_result_t));
    if (!res) {
        knishio_graphql_response_free(response);
        return KNISHIO_ERROR_MEMORY;
    }
    
    if (response->success && response->data) {
        res->success = true;
        
        /* Parse wallet bundle from GraphQL response following 2025 C17 best practices */
        knishio_json_t* json_root = knishio_json_parse(response->data, NULL);
        if (json_root) {
            /* Extract bundle data from data.WalletBundle */
            knishio_json_t* bundle_obj = knishio_json_get_path(json_root, "data.WalletBundle");
            if (bundle_obj && knishio_json_get_type(bundle_obj) == KNISHIO_JSON_OBJECT) {
                /* Get wallets array from bundle */
                knishio_json_t* wallets_array = knishio_json_get_path(bundle_obj, "wallets");
                if (wallets_array && knishio_json_get_type(wallets_array) == KNISHIO_JSON_ARRAY) {
                    size_t array_size = knishio_json_array_size(wallets_array);
                    
                    if (array_size > 0) {
                        /* Allocate wallet array */
                        res->wallets = knishio_calloc(array_size, sizeof(knishio_wallet_t*));
                        if (res->wallets) {
                            res->wallet_count = 0;
                            
                            /* Parse each wallet in the bundle */
                            for (size_t i = 0; i < array_size; i++) {
                                knishio_json_t* wallet_obj = knishio_json_array_get(wallets_array, i);
                                if (wallet_obj && knishio_json_get_type(wallet_obj) == KNISHIO_JSON_OBJECT) {
                                    knishio_wallet_t* wallet = knishio_calloc(1, sizeof(knishio_wallet_t));
                                    if (wallet) {
                                        /* Extract wallet fields from bundle */
                                        const char* address = knishio_json_get_string_path(wallet_obj, "address");
                                        const char* token = knishio_json_get_string_path(wallet_obj, "token");
                                        const char* amount = knishio_json_get_string_path(wallet_obj, "amount");
                                        const char* position = knishio_json_get_string_path(wallet_obj, "position");
                                        
                                        /* Extract bundle hash from parent object */
                                        const char* bundle_hash = knishio_json_get_string_path(bundle_obj, "bundleHash");
                                        
                                        /* Populate wallet structure */
                                        if (address) wallet->address = knishio_strdup(address);
                                        if (bundle_hash) wallet->bundle_hash = knishio_strdup(bundle_hash);
                                        if (token) wallet->token = knishio_strdup(token);
                                        if (amount) wallet->balance = strtod(amount, NULL);
                                        if (position) wallet->position = knishio_strdup(position);
                                        
                                        res->wallets[res->wallet_count] = wallet;
                                        res->wallet_count++;
                                    } else {
                                        /* Memory allocation failed */
                                        break;
                                    }
                                }
                            }
                        } else {
                            /* Failed to allocate wallet array */
                            res->success = false;
                            res->error_message = knishio_strdup("Failed to allocate memory for bundle wallets");
                        }
                    } else {
                        /* Empty bundle */
                        res->wallets = NULL;
                        res->wallet_count = 0;
                    }
                } else {
                    /* No wallets array in bundle */
                    res->wallets = NULL;
                    res->wallet_count = 0;
                }
            } else {
                /* No WalletBundle found in response */
                res->success = false;
                res->error_message = knishio_strdup("No wallet bundle found in response");
            }
            
            knishio_json_free(json_root);
        } else {
            /* JSON parsing failed */
            res->success = false;
            res->error_message = knishio_strdup("Failed to parse bundle JSON response");
        }
    } else {
        res->success = false;
        res->error_message = response->errors ? 
            knishio_strdup(response->errors) : 
            knishio_strdup("Query failed");
    }
    
    knishio_graphql_response_free(response);
    *result = res;
    
    return KNISHIO_SUCCESS;
}

/* Copies the string member `name` of `node` to *out (NULL when absent, null or not a string);
 * false when the copy cannot be allocated. */
static bool copy_member(const cJSON* node, const char* name, char** out) {
    const char* text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node, name));
    *out = text ? knishio_strdup(text) : NULL;
    return !text || *out;
}

/* Whether the member `name` of `node` is a string of 64 hexadecimal characters. */
static bool has_hex64_member(const cJSON* node, const char* name) {
    const char* text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node, name));
    return text && strlen(text) == 64 && knishio_is_valid_hex(text);
}

/* Why `head` (data.ContinuId) is not a wallet `bundle` can sign with, or NULL when it is one. */
static const char* continuid_wallet_defect(const cJSON* head, const char* bundle) {
    const char* token = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(head, "tokenSlug"));
    const char* owner = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(head, "bundleHash"));
    if (!cJSON_IsObject(head)) {
        return "ContinuId is neither a wallet nor null";
    }
    if (!owner || strcmp(owner, bundle) != 0) {
        return "ContinuId names another bundle";
    }
    if (!token || strcmp(token, "USER") != 0) {
        return "ContinuId is not a USER wallet";
    }
    if (!has_hex64_member(head, "position")) {
        return "ContinuId has no valid position";
    }
    if (!has_hex64_member(head, "address")) {
        return "ContinuId has no valid address";
    }
    return NULL;
}

/* Fills `res` from the reply to QueryContinuId. Success with a wallet, or success without one for
 * an explicit null (a bundle that has not written yet). Anything else a reply can hold is a
 * failed read (success false + error_message): it must never be taken for a new identity. */
static knishio_error_t decode_continuid(
    const knishio_graphql_response_t* response,
    const char* bundle,
    knishio_continuId_result_t* res
) {
    cJSON* root = response->data ? cJSON_ParseWithOpts(response->data, NULL, true) : NULL;
    const cJSON* errors = cJSON_GetObjectItemCaseSensitive(root, "errors");
    const cJSON* head = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "data"), "ContinuId");
    const char* defect = NULL;
    if (response->status_code < 200 || response->status_code >= 300) {
        defect = "ContinuId query failed: unexpected HTTP status";
    } else if (!root) {
        defect = "ContinuId reply is not JSON";
    } else if (errors && !cJSON_IsNull(errors) && !(cJSON_IsArray(errors) && cJSON_GetArraySize(errors) == 0)) {
        defect = "ContinuId query returned errors";
    } else if (!head) {
        defect = "ContinuId is missing from the reply";
    } else if (!cJSON_IsNull(head)) {
        defect = continuid_wallet_defect(head, bundle);
    }

    bool copied = true;
    if (defect) {
        res->error_message = knishio_strdup(response->errors ? response->errors : defect);
        copied = res->error_message != NULL;
    } else {
        res->bundle_hash = knishio_strdup(bundle);
        copied = res->bundle_hash != NULL;
        if (copied && cJSON_IsObject(head)) {
            knishio_wallet_t* wallet = knishio_calloc(1, sizeof(knishio_wallet_t));
            res->wallet = wallet;
            copied = wallet
                && copy_member(head, "position", &wallet->position)
                && copy_member(head, "address", &wallet->address)
                && copy_member(head, "tokenSlug", &wallet->token)
                && copy_member(head, "bundleHash", &wallet->bundle_hash)
                && copy_member(head, "pubkey", &wallet->pubkey)
                && copy_member(head, "characters", &wallet->characters);
        }
        res->success = copied;
    }
    cJSON_Delete(root);
    return copied ? KNISHIO_SUCCESS : KNISHIO_ERROR_MEMORY;
}

/* Query ContinuId */
knishio_error_t knishio_client_query_continuId(
    knishio_client_t* client,
    const char* bundle,
    knishio_continuId_result_t** result
) {
    if (!client || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *result = NULL;

    char* own_bundle = NULL;
    if (!bundle) {
        knishio_error_t own_error = knishio_client_own_bundle(client, &own_bundle);
        if (own_error != KNISHIO_SUCCESS) {
            return own_error;
        }
        bundle = own_bundle;
    }

    /* Build variables — the ContinuID chain is the USER token relay. */
    cJSON* vars = cJSON_CreateObject();
    const bool built = vars && cJSON_AddStringToObject(vars, "bundle", bundle)
        && cJSON_AddStringToObject(vars, "token", "USER");
    char* variables = built ? cJSON_PrintUnformatted(vars) : NULL;
    cJSON_Delete(vars);
    if (!variables) {
        knishio_free(own_bundle);
        return KNISHIO_ERROR_MEMORY;
    }

    /* Execute through the client transport (TLS settings, auth header, the valid-body
     * serialization). */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "QueryContinuId",
        .query = QUERY_CONTINUID,
        .variables_json = variables,
        .requires_auth = false,
        .is_mutation = false
    };

    knishio_continuId_result_t* res = NULL;
    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    cJSON_free(variables);
    if (error == KNISHIO_SUCCESS) {
        res = knishio_calloc(1, sizeof(knishio_continuId_result_t));
        error = res ? decode_continuid(response, bundle, res) : KNISHIO_ERROR_MEMORY;
    }
    knishio_graphql_response_free(response);
    knishio_free(own_bundle);
    if (error != KNISHIO_SUCCESS) {
        knishio_continuId_result_free(res);
        return error;
    }
    *result = res;
    return KNISHIO_SUCCESS;
}

/* Result management functions */

void knishio_create_wallet_result_free(knishio_create_wallet_result_t* result) {
    if (!result) return;
    
    if (result->wallet) {
        knishio_wallet_cleanup(result->wallet);
        knishio_free(result->wallet);
    }
    knishio_free(result->molecular_hash);
    knishio_free(result->error_message);
    knishio_free(result);
}

void knishio_wallet_list_result_free(knishio_wallet_list_result_t* result) {
    if (!result) return;
    
    if (result->wallets) {
        for (size_t i = 0; i < result->wallet_count; i++) {
            if (result->wallets[i]) {
                knishio_wallet_cleanup(result->wallets[i]);
                knishio_free(result->wallets[i]);
            }
        }
        knishio_free(result->wallets);
    }
    knishio_free(result->error_message);
    knishio_free(result);
}

void knishio_continuId_result_free(knishio_continuId_result_t* result) {
    if (!result) return;
    
    knishio_free(result->bundle_hash);
    if (result->wallet) {
        knishio_wallet_cleanup(result->wallet);
        knishio_free(result->wallet);
    }
    knishio_free(result->error_message);
    knishio_free(result);
}

/* Result accessor functions */

bool knishio_create_wallet_result_is_success(const knishio_create_wallet_result_t* result) {
    return result ? result->success : false;
}

knishio_wallet_t* knishio_create_wallet_result_get_wallet(const knishio_create_wallet_result_t* result) {
    return result ? result->wallet : NULL;
}

size_t knishio_wallet_list_result_get_count(const knishio_wallet_list_result_t* result) {
    return result ? result->wallet_count : 0;
}

knishio_wallet_t* knishio_wallet_list_result_get_wallet(
    const knishio_wallet_list_result_t* result,
    size_t index
) {
    if (!result || index >= result->wallet_count) {
        return NULL;
    }
    return result->wallets[index];
}