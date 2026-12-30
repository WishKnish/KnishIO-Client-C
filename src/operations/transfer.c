/**
 * @file operations/transfer.c
 * @brief Token transfer operations implementation for KnishIO C SDK
 */

#include "knishio/knishio.h"  /* Include main header first for all type definitions */
#include "knishio/operations/transfer.h"
#include "knishio/graphql.h"
#include "knishio/json/builder.h"
#include "knishio/json/parser.h"
#include "../token_unit_internal.h"  /* knishio_wallet_from_reply_json */
#include "knishio/client_ops.h"  /* knishio_client_get_source_wallet_continuid, execute_graphql */
#include "operations_internal.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include <cjson/cJSON.h>

/* QueryBalance GraphQL query template. Selects tokenUnits { id name metas } so
 * query_balance_wallet reads stackable units back (validator's Wallet.tokenUnits
 * resolver, gap SDK-001 Phase 1). `type` selects buffer rows ("buffer") or regular rows
 * (absent, the default) — validator 0.6.1, contract 9.6. */
static const char* QUERY_BALANCE =
    "query QueryBalance($address: String, $bundleHash: String, $token: String, $type: String) {"
    "  Balance(address: $address, bundleHash: $bundleHash, token: $token, type: $type) {"
    "    address"
    "    bundleHash"
    "    tokenSlug"
    "    batchId"
    "    position"
    "    amount"
    "    characters"
    "    tokenUnits { id name metas }"
    "  }"
    "}";

/* Generic ProposeMolecule mutation (camelCase molecularHash — the cycle-40 fix). Used by BOTH
 * burn and transfer: all molecule submission goes through the validator's ProposeMolecule.
 * (The old snake-case TransferTokens mutation + single-atom build_transfer_molecule were removed.) */
static const char* PROPOSE_MOLECULE_MUTATION =
    "mutation ProposeMolecule($molecule: MoleculeInput!) {"
    "  ProposeMolecule(molecule: $molecule) {"
    "    molecularHash"
    "    status"
    "    reason"
    "    payload"
    "    createdAt"
    "  }"
    "}";

/* Main transfer function (canonical 3-V molecule; mirrors burn's resolve+submit). */
knishio_error_t knishio_client_transfer_tokens(
    knishio_client_t* client,
    const knishio_transfer_params_t* params,
    knishio_transfer_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (!params->recipient || !params->token) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (params->unit_count > 0 && params->amount > 0) {
        return KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT;  /* can't move units AND an amount (JS StackableUnitAmountException) */
    }
    /* Units-only stackable transfer → amount = unit count (mirrors transfer_tokens_multi). */
    int64_t amt = (params->unit_count > 0) ? (int64_t) params->unit_count : (int64_t) params->amount;
    if (amt <= 0) {
        return KNISHIO_ERROR_INVALID_ARGS;  /* nothing to transfer */
    }

    /* Canonical transfer = 3 V-atoms (source -balance, recipient +amount as a claimable shadow,
     * remainder +(balance-amount)); sum 0. Mirrors burn's resolve+submit pattern; the SOURCE is the
     * funded TOKEN wallet (V-isotope signs at its registered position), NOT the USER ContinuID. */
    knishio_wallet_t* user = NULL;        /* USER ContinuID wallet → client secret + bundle */
    knishio_wallet_t* source = NULL;      /* the funded token wallet (transfer source) */
    knishio_wallet_t* recipient = NULL;   /* shadow wallet for the recipient bundle */
    knishio_wallet_t* remainder = NULL;
    knishio_wallet_t* bw = NULL;          /* Balance-parsed wallet → carries the source's tokenUnits */
    char* remainder_position = NULL;
    char* tok_position = NULL;
    char* tok_amount = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;

    /* 1. Resolve the client secret + bundle via the USER ContinuID wallet. */
    knishio_error_t error = knishio_client_get_source_wallet_continuid(client, "USER", &user);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    /* 2. Query Balance(bundleHash, token) → the funded token wallet's position + amount. */
    {
        char vars[256];
        snprintf(vars, sizeof(vars), "{\"bundleHash\":\"%s\",\"token\":\"%s\"}",
                 user->bundle_hash, params->token);
        knishio_graphql_operation_t op = {
            .name = "QueryBalance", .query = QUERY_BALANCE,
            .variables_json = vars, .requires_auth = false, .is_mutation = false
        };
        error = knishio_client_execute_graphql(client, &op, &response);
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (response->success && response->data) {
            knishio_json_t* root = knishio_json_parse(response->data, NULL);
            if (root) {
                const char* p = knishio_json_get_string_path(root, "data.Balance.position");
                const char* a = knishio_json_get_string_path(root, "data.Balance.amount");
                if (p) tok_position = knishio_strdup(p);
                if (a) tok_amount = knishio_strdup(a);
                /* Also parse the FULL Balance wallet (incl. tokenUnits) so the source carries its
                 * stackable units — otherwise split_units has nothing to partition and the V-atoms
                 * emit no tokenUnits meta, so the validator never routes the units (mirrors
                 * transfer_tokens_multi's source-units fix). A unit whose metas are not JSON fails
                 * the transfer (JS createFromGraphQL throws). */
                knishio_json_t* bal = knishio_json_get_path(root, "data.Balance");
                if (bal) {
                    error = knishio_wallet_from_reply_json(bal, NULL, &bw);
                    knishio_json_free(bal);
                }
                knishio_json_free(root);
            }
        }
        knishio_graphql_response_free(response);
        response = NULL;
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (!tok_position || strlen(tok_position) != 64 || !tok_amount) {
            error = KNISHIO_ERROR_INVALID_RESPONSE;  /* no funded token wallet to transfer from */
            goto cleanup;
        }
    }

    /* 3. Source = the funded token wallet (re-derives the key from secret+token+position at the
     * OTS version its ledger address was derived at; carries the balance + the stackable
     * tokenUnits parsed from the Balance response). */
    error = knishio_client_own_wallet_at(client, user->secret, params->token, tok_position,
                                         bw ? bw->address : NULL, &source);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    source->balance = (double) strtoll(tok_amount, NULL, 10);
    if (bw) {
        /* Move the parsed token units onto the (key-bearing) source wallet (re-derived source has
         * none, so a plain assign is safe — ownership transfers from bw, which is freed in cleanup). */
        source->token_units = bw->token_units;
        source->token_unit_count = bw->token_unit_count;
        bw->token_units = NULL;
        bw->token_unit_count = 0;
    }
    if (source->balance < amt) {
        error = KNISHIO_ERROR_BALANCE_INSUFFICIENT;
        goto cleanup;
    }

    /* 4. Recipient = a shadow wallet for the recipient bundle (no secret → empty position/address;
     * the validator keys the claimable shadow by bundle + token + batchId). A fresh recipient in a
     * pure-V molecule REQUIRES a batchId; callers pass one for a claimable transfer. */
    recipient = knishio_calloc(1, sizeof(knishio_wallet_t));
    if (!recipient) {
        error = KNISHIO_ERROR_MEMORY;
        goto cleanup;
    }
    recipient->token = knishio_strdup(params->token);
    recipient->bundle_hash = knishio_strdup(params->recipient);
    recipient->position = knishio_strdup("");
    recipient->address = knishio_strdup("");
    if (params->batch_id) {
        recipient->batch_id = knishio_strdup(params->batch_id);
    }

    /* 5. Remainder: a fresh same-token wallet (the change returns to the source identity). */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, user->secret, params->token, remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 5b. Stackable (NFT) transfer: partition the source's tokenUnits → source + recipient get the
     * SENT units, remainder keeps the rest; init_value emits each atom's tokenUnits. No-op for a
     * fungible transfer (unit_count == 0). */
    if (params->unit_count > 0) {
        knishio_wallet_split_units(source, (char**)params->units, params->unit_count, remainder, recipient);
    }

    /* 6. Build the molecule + the canonical 3-V-atom value transfer. */
    error = knishio_molecule_create(
        &molecule, user->secret, user->bundle_hash, source, remainder,
        knishio_client_get_cell_slug(client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_init_value(molecule, recipient, amt);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 7. Hash + sign (the source token wallet's bundle = the source identity's bundle). */
    error = knishio_molecule_generate_hash(molecule);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_client_sign_molecule(client, molecule, user->bundle_hash);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 8. Check (contract 9.7) + submit via ProposeMolecule. */
    error = knishio_client_submit_molecule(client, molecule, "ProposeMolecule",
                                           PROPOSE_MOLECULE_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 9. Build result. */
    {
        knishio_transfer_result_t* res = knishio_calloc(1, sizeof(knishio_transfer_result_t));
        if (!res) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        if (response->success && response->molecular_hash) {
            res->success = true;
            res->molecular_hash = knishio_strdup(response->molecular_hash);
            res->response = response->data ? knishio_strdup(response->data) : NULL;
        } else {
            res->success = false;
            res->error_message = response->errors ?
                knishio_strdup(response->errors) :
                knishio_strdup("Transfer failed");
        }
        *result = res;
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    knishio_molecule_free_deep(molecule);  /* the molecule owns the atoms it built */
    if (remainder_position) knishio_free(remainder_position);
    if (tok_position) knishio_free(tok_position);
    if (tok_amount) knishio_free(tok_amount);
    if (source) knishio_wallet_free(source);
    if (recipient) knishio_wallet_free(recipient);
    if (remainder) knishio_wallet_free(remainder);
    if (bw) knishio_wallet_free(bw);
    if (user) knishio_wallet_free(user);
    return error;
}

knishio_error_t knishio_client_transfer_tokens_multi(
    knishio_client_t* client,
    const knishio_transfer_multi_params_t* params,
    knishio_transfer_result_t** result
) {
    if (!client || !params || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (!params->token || !params->recipients || params->recipient_count == 0) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    size_t n = params->recipient_count;
    knishio_error_t error = KNISHIO_SUCCESS;
    knishio_wallet_t* user = NULL;          /* USER ContinuID wallet → client secret + bundle */
    knishio_wallet_t* source = NULL;        /* the funded token wallet */
    knishio_wallet_t** recipients = NULL;   /* N shadow wallets */
    knishio_wallet_t* remainder = NULL;
    knishio_wallet_t* bw = NULL;            /* Balance wallet (carries the source's tokenUnits) */
    int64_t* amounts = NULL;
    const char*** unit_lists = NULL;
    size_t* unit_counts = NULL;
    char* remainder_position = NULL;
    char* tok_position = NULL;
    char* tok_amount = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;

    amounts = knishio_calloc(n, sizeof(int64_t));
    unit_lists = knishio_calloc(n, sizeof(const char**));
    unit_counts = knishio_calloc(n, sizeof(size_t));
    recipients = knishio_calloc(n, sizeof(knishio_wallet_t*));
    if (!amounts || !unit_lists || !unit_counts || !recipients) {
        error = KNISHIO_ERROR_MEMORY;
        goto cleanup;
    }

    /* Per-recipient amount: stackable -> unit_count; fungible -> amount (never both). */
    int64_t total = 0;
    for (size_t i = 0; i < n; i++) {
        const knishio_transfer_recipient_t* r = &params->recipients[i];
        if (r->unit_count > 0) {
            if (r->amount > 0) {
                error = KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT;  /* can't move units AND an amount (JS StackableUnitAmountException) */
                goto cleanup;
            }
            amounts[i] = (int64_t) r->unit_count;
        } else {
            amounts[i] = r->amount;
        }
        unit_lists[i] = r->units;
        unit_counts[i] = r->unit_count;
        total += amounts[i];
    }

    /* 1. Resolve the client secret + bundle via the USER ContinuID wallet. */
    error = knishio_client_get_source_wallet_continuid(client, "USER", &user);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 2. Query Balance(bundleHash, token) → the funded token wallet's position + amount. */
    {
        char vars[256];
        snprintf(vars, sizeof(vars), "{\"bundleHash\":\"%s\",\"token\":\"%s\"}",
                 user->bundle_hash, params->token);
        knishio_graphql_operation_t op = {
            .name = "QueryBalance", .query = QUERY_BALANCE,
            .variables_json = vars, .requires_auth = false, .is_mutation = false
        };
        error = knishio_client_execute_graphql(client, &op, &response);
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (response->success && response->data) {
            knishio_json_t* root = knishio_json_parse(response->data, NULL);
            if (root) {
                const char* p = knishio_json_get_string_path(root, "data.Balance.position");
                const char* a = knishio_json_get_string_path(root, "data.Balance.amount");
                if (p) tok_position = knishio_strdup(p);
                if (a) tok_amount = knishio_strdup(a);
                /* Also parse the FULL Balance wallet (incl. tokenUnits) so the source carries its
                 * stackable units — otherwise split_units_multi has nothing to partition and the
                 * V-atoms emit no tokenUnits meta, so the validator never routes the units. A unit
                 * whose metas are not JSON fails the transfer (JS createFromGraphQL throws). */
                knishio_json_t* bal = knishio_json_get_path(root, "data.Balance");
                if (bal) {
                    error = knishio_wallet_from_reply_json(bal, NULL, &bw);
                    knishio_json_free(bal);
                }
                knishio_json_free(root);
            }
        }
        knishio_graphql_response_free(response);
        response = NULL;
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (!tok_position || strlen(tok_position) != 64 || !tok_amount) {
            error = KNISHIO_ERROR_INVALID_RESPONSE;
            goto cleanup;
        }
    }

    /* 3. Source = the funded token wallet (re-derives the signing key at the registered position
     * and the OTS version its ledger address was derived at; carries the balance + the stackable
     * tokenUnits parsed from the Balance response). */
    error = knishio_client_own_wallet_at(client, user->secret, params->token, tok_position,
                                         bw ? bw->address : NULL, &source);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    source->balance = (double) strtoll(tok_amount, NULL, 10);
    if (bw) {
        /* Move the parsed token units onto the (key-bearing) source wallet (re-derived source has
         * none, so a plain assign is safe — ownership transfers from bw, which is freed in cleanup). */
        source->token_units = bw->token_units;
        source->token_unit_count = bw->token_unit_count;
        bw->token_units = NULL;
        bw->token_unit_count = 0;
    }
    if (source->balance < total) {
        error = KNISHIO_ERROR_BALANCE_INSUFFICIENT;
        goto cleanup;
    }

    /* 4. N recipient shadow wallets (empty position/address; keyed by bundle + token + batchId). */
    for (size_t i = 0; i < n; i++) {
        const knishio_transfer_recipient_t* r = &params->recipients[i];
        knishio_wallet_t* rw = knishio_calloc(1, sizeof(knishio_wallet_t));
        if (!rw) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        recipients[i] = rw;
        rw->token = knishio_strdup(params->token);
        rw->bundle_hash = knishio_strdup(r->bundle_hash);
        rw->position = knishio_strdup("");
        rw->address = knishio_strdup("");
        if (r->batch_id) {
            rw->batch_id = knishio_strdup(r->batch_id);
        }
    }

    /* 5. Remainder: a fresh same-token wallet (the change returns to the source identity). */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, user->secret, params->token, remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 5b. Stackable: partition the source's tokenUnits → source keeps the SENT union, each recipient
     * its subset, remainder the KEPT. No-op for a fungible transfer (all unit counts 0). */
    {
        bool any_units = false;
        for (size_t i = 0; i < n; i++) {
            if (unit_counts[i] > 0) { any_units = true; break; }
        }
        if (any_units) {
            knishio_wallet_split_units_multi(source, unit_lists, unit_counts, recipients, n, remainder);
        }
    }

    /* 6. Build the molecule + the (N+2)-V-atom value transfer. */
    error = knishio_molecule_create(
        &molecule, user->secret, user->bundle_hash, source, remainder,
        knishio_client_get_cell_slug(client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_init_values(molecule, recipients, amounts, n);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 7. Hash + sign (the source identity's bundle). */
    error = knishio_molecule_generate_hash(molecule);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_client_sign_molecule(client, molecule, user->bundle_hash);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 8. Check (contract 9.7) + submit via ProposeMolecule. */
    error = knishio_client_submit_molecule(client, molecule, "ProposeMolecule",
                                           PROPOSE_MOLECULE_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 9. Build result. */
    {
        knishio_transfer_result_t* res = knishio_calloc(1, sizeof(knishio_transfer_result_t));
        if (!res) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        if (response->success && response->molecular_hash) {
            res->success = true;
            res->molecular_hash = knishio_strdup(response->molecular_hash);
            res->response = response->data ? knishio_strdup(response->data) : NULL;
        } else {
            res->success = false;
            res->error_message = response->errors ?
                knishio_strdup(response->errors) :
                knishio_strdup("Transfer failed");
        }
        *result = res;
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    knishio_molecule_free_deep(molecule);  /* the molecule owns the atoms it built */
    if (remainder_position) knishio_free(remainder_position);
    if (tok_position) knishio_free(tok_position);
    if (tok_amount) knishio_free(tok_amount);
    if (source) knishio_wallet_free(source);
    if (recipients) {
        for (size_t i = 0; i < n; i++) {
            if (recipients[i]) knishio_wallet_free(recipients[i]);
        }
        knishio_free(recipients);
    }
    if (remainder) knishio_wallet_free(remainder);
    if (bw) knishio_wallet_free(bw);
    if (user) knishio_wallet_free(user);
    knishio_free(amounts);
    knishio_free(unit_lists);
    knishio_free(unit_counts);
    return error;
}

/* Query balance function - simplified interface */
knishio_error_t knishio_client_query_balance(
    knishio_client_t* client,
    const char* token,
    const char* bundle_hash,
    char** balance
) {
    if (!client || !balance) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Build variables JSON (cJSON escapes the values and sizes the text) */
    cJSON* vars = cJSON_CreateObject();
    bool built = vars
        && (!bundle_hash || cJSON_AddStringToObject(vars, "bundleHash", bundle_hash))
        && (!token || cJSON_AddStringToObject(vars, "token", token));
    char* variables = built ? cJSON_PrintUnformatted(vars) : NULL;
    cJSON_Delete(vars);
    if (!variables) {
        return KNISHIO_ERROR_MEMORY;
    }

    /* Execute through the client transport (auth token as X-Auth-Token; Balance reads are
     * auth-gated). */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "QueryBalance",
        .query = QUERY_BALANCE,
        .variables_json = variables,
        .requires_auth = true,
        .is_mutation = false
    };

    knishio_error_t error = knishio_client_execute_graphql(client, &operation, &response);
    cJSON_free(variables);

    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    
    /* Parse balance from response following 2025 C17 best practices */
    if (response->data && response->success) {
        knishio_json_t* json_root = knishio_json_parse(response->data, NULL);
        if (json_root) {
            /* Extract amount from data.Balance.amount */
            const char* balance_amount = knishio_json_get_string_path(json_root, "data.Balance.amount");
            if (balance_amount && strlen(balance_amount) > 0) {
                *balance = knishio_strdup(balance_amount);
            } else {
                /* No balance found - could be new wallet with 0 balance */
                *balance = knishio_strdup("0.0");
            }
            
            knishio_json_free(json_root);
        } else {
            /* JSON parsing failed */
            *balance = knishio_strdup("0.0");
        }
    } else {
        *balance = NULL;
        error = KNISHIO_ERROR_INVALID_RESPONSE;
    }
    
    knishio_graphql_response_free(response);
    return error;
}

/* Query a full balance WALLET (balance + stackable token_units) for the authenticated
 * bundle + token. Completes the all-C stackable round-trip (create_token -> query units
 * back), mirroring the JS queryBalance().payload(). Reuses the cycle-72 response parser
 * (knishio_wallet_from_reply_json) which populates wallet->token_units
 * from the validator's Wallet.tokenUnits resolver (gap SDK-001 Phase 1, cycle 75).
 *
 * The caller owns *wallet (free with knishio_wallet_free). A null data.Balance (no
 * balance for this bundle+token, or a shadow) leaves *wallet == NULL and returns SUCCESS.
 * A unit whose metas are not JSON returns KNISHIO_ERROR_JSON_PARSE with *wallet == NULL
 * (JS createFromGraphQL throws). */
knishio_error_t knishio_client_query_balance_wallet(
    knishio_client_t* client,
    const char* token,
    knishio_wallet_t** wallet
) {
    return knishio_client_query_balance_wallet_of_type(client, token, NULL, wallet);
}

knishio_error_t knishio_client_query_balance_wallet_of_type(
    knishio_client_t* client,
    const char* token,
    const char* type,
    knishio_wallet_t** wallet
) {
    if (!client || !token || !wallet) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *wallet = NULL;

    /* Resolve the CANONICAL bundle (shake256(secret,256), 64-char) from the client secret alone —
     * NOT knishio_client_get_bundle (which is shake256(secret,512), a different 128-char hash). A
     * bundle lookup reads no ledger wallet, so no OTS version is bound here. */
    char* bundle = NULL;
    knishio_error_t error = knishio_client_own_bundle(client, &bundle);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    char variables[320];
    if (type) {
        snprintf(variables, sizeof(variables),
                 "{\"bundleHash\":\"%s\",\"token\":\"%s\",\"type\":\"%s\"}", bundle, token, type);
    } else {
        snprintf(variables, sizeof(variables),
                 "{\"bundleHash\":\"%s\",\"token\":\"%s\"}", bundle, token);
    }
    knishio_free(bundle);

    /* Balance reads are auth-gated by the validator -> requires_auth=true fails fast (KNISHIO_ERROR_AUTH)
     * if the client isn't authenticated; execute_graphql propagates client->auth_token as X-Auth-Token. */
    knishio_graphql_response_t* response = NULL;
    knishio_graphql_operation_t operation = {
        .name = "QueryBalance",
        .query = QUERY_BALANCE,
        .variables_json = variables,
        .requires_auth = true,
        .is_mutation = false
    };
    error = knishio_client_execute_graphql(client, &operation, &response);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    if (response->success && response->data) {
        knishio_json_t* root = knishio_json_parse(response->data, NULL);
        if (root) {
            knishio_json_t* bal = knishio_json_get_path(root, "data.Balance");
            if (bal && knishio_json_get_type(bal) == KNISHIO_JSON_OBJECT) {
                /* Reuse the cycle-72 parser: fields + balance + tokenUnits -> token_units.
                 * secret=NULL (read-only wallet; no signing-key derivation needed). */
                error = knishio_wallet_from_reply_json(bal, NULL, wallet);
            }
            if (bal) knishio_json_free(bal);
            knishio_json_free(root);
        }
    }

    knishio_graphql_response_free(response);
    return error;
}

/* Query source wallet for transfers with validation */
knishio_error_t knishio_client_query_source_wallet(
    knishio_client_t* client,
    const char* token,
    double amount,
    const char* type,
    knishio_wallet_t** wallet
) {
    if (!client || !token || !wallet || amount < 0) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    /* Default type to "regular" if not specified */
    if (!type) {
        type = "regular";
    }
    
    /* First query the balance to get wallet information */
    char* balance_str = NULL;
    knishio_error_t error = knishio_client_query_balance(client, token, NULL, &balance_str);
    
    if (error != KNISHIO_SUCCESS || !balance_str) {
        return error == KNISHIO_SUCCESS ? KNISHIO_ERROR_INVALID_RESPONSE : error;
    }
    
    /* Parse balance value */
    double current_balance = strtod(balance_str, NULL);
    free(balance_str);
    
    /* Check if balance is sufficient */
    if (current_balance < amount) {
        return KNISHIO_ERROR_BALANCE_INSUFFICIENT;
    }
    
    /* For now, create a minimal wallet structure */
    /* TODO: Parse full wallet details from GraphQL response */
    knishio_wallet_t* source_wallet = calloc(1, sizeof(knishio_wallet_t));
    if (!source_wallet) {
        return KNISHIO_ERROR_MEMORY;
    }
    
    source_wallet->token = knishio_strdup(token);
    source_wallet->initialized = true;
    
    /* TODO: Validate that wallet is not a shadow wallet */
    /* (JavaScript checks that position and address are not null/empty) */
    
    *wallet = source_wallet;
    return KNISHIO_SUCCESS;
}

/* Burn tokens (transfer to null address) */
knishio_error_t knishio_client_burn_tokens(
    knishio_client_t* client,
    const char* token,
    double amount,
    const char** units,
    size_t unit_count,
    knishio_transfer_result_t** result
) {
    if (!client || !token || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    /* JS burnTokens: units set the amount (their count) and units together with an amount are
     * refused (StackableUnitAmountException); Molecule.burnToken refuses a negative amount
     * (NegativeAmountException) and accepts 0. Checked before any request. */
    if (unit_count > 0 && amount > 0) {
        return KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT;
    }
    if (unit_count == 0 && amount < 0) {
        return KNISHIO_ERROR_NEGATIVE_AMOUNT;
    }
    const int64_t amt = (unit_count > 0) ? (int64_t) unit_count : (int64_t) amount;

    /* Canonical burn = 3 V-atoms (source -balance, +amount to the all-zeros burn bundle,
     * remainder +(balance-amount)); sum 0. Mirrors create_token's resolve+submit pattern,
     * but the SOURCE is the funded TOKEN wallet (V-isotope signs at its registered position),
     * NOT the USER ContinuID. (The old delegation to transfer_tokens built a single float
     * atom to the all-zeros ADDRESS — non-canonical.) */
    knishio_wallet_t* user = NULL;       /* USER ContinuID wallet → client secret + bundle */
    knishio_wallet_t* source = NULL;     /* the funded token wallet (burn source) */
    knishio_wallet_t* remainder = NULL;
    knishio_wallet_t* bw = NULL;         /* Balance-parsed wallet → carries the source's tokenUnits */
    char* remainder_position = NULL;
    char* tok_position = NULL;
    char* tok_amount = NULL;
    char* tok_address = NULL;
    knishio_molecule_t* molecule = NULL;
    knishio_graphql_response_t* response = NULL;

    /* 1. Resolve the client secret + bundle via the USER ContinuID wallet. */
    knishio_error_t error = knishio_client_get_source_wallet_continuid(client, "USER", &user);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }

    /* 2. Query Balance(bundleHash, token) → the funded token wallet's position + amount. */
    {
        char vars[256];
        snprintf(vars, sizeof(vars), "{\"bundleHash\":\"%s\",\"token\":\"%s\"}",
                 user->bundle_hash, token);
        knishio_graphql_operation_t op = {
            .name = "QueryBalance", .query = QUERY_BALANCE,
            .variables_json = vars, .requires_auth = false, .is_mutation = false
        };
        error = knishio_client_execute_graphql(client, &op, &response);
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (response->success && response->data) {
            knishio_json_t* root = knishio_json_parse(response->data, NULL);
            if (root) {
                const char* p = knishio_json_get_string_path(root, "data.Balance.position");
                const char* a = knishio_json_get_string_path(root, "data.Balance.amount");
                const char* w = knishio_json_get_string_path(root, "data.Balance.address");
                if (p) tok_position = knishio_strdup(p);
                if (a) tok_amount = knishio_strdup(a);
                if (w) tok_address = knishio_strdup(w);
                if (unit_count > 0) {
                    /* The source must carry its stackable units for split_units to partition
                     * them (as transfer_tokens does); a fungible burn skips it. A unit whose
                     * metas are not JSON fails the burn (JS createFromGraphQL throws). */
                    knishio_json_t* bal = knishio_json_get_path(root, "data.Balance");
                    if (bal) {
                        error = knishio_wallet_from_reply_json(bal, NULL, &bw);
                        knishio_json_free(bal);
                    }
                }
                knishio_json_free(root);
            }
        }
        knishio_graphql_response_free(response);
        response = NULL;
        if (error != KNISHIO_SUCCESS) {
            goto cleanup;
        }
        if (!tok_position || strlen(tok_position) != 64 || !tok_amount) {
            error = KNISHIO_ERROR_INVALID_RESPONSE;  /* no funded token wallet to burn from */
            goto cleanup;
        }
    }

    /* 3. Burn source = the funded token wallet (re-derives the key from secret+token+position at
     * the OTS version its ledger address was derived at). */
    error = knishio_client_own_wallet_at(client, user->secret, token, tok_position, tok_address, &source);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    source->balance = (double) strtoll(tok_amount, NULL, 10);
    if (bw) {
        /* Move the parsed token units onto the key-bearing source (it has none; bw is freed in
         * cleanup), as transfer_tokens does. */
        source->token_units = bw->token_units;
        source->token_unit_count = bw->token_unit_count;
        bw->token_units = NULL;
        bw->token_unit_count = 0;
    }

    /* 4. Remainder: a fresh same-token wallet (the change returns to the source identity). */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, user->secret, token, remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 4b. Stackable (NFT) burn: partition the source's tokenUnits (parsed from Balance above) →
     * source keeps the BURNED units, remainder keeps the rest (no recipient); init_burn then emits
     * each atom's tokenUnits. No-op for a fungible burn (unit_count == 0). */
    if (unit_count > 0) {
        knishio_wallet_split_units(source, (char**)units, unit_count, remainder, NULL);
    }

    /* 5. Build the molecule + the canonical 3-V-atom burn. */
    error = knishio_molecule_create(
        &molecule, user->secret, user->bundle_hash, source, remainder,
        knishio_client_get_cell_slug(client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_init_burn(molecule, amt);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 6. Hash + sign (the source token wallet's bundle = the source identity's bundle). */
    error = knishio_molecule_generate_hash(molecule);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_client_sign_molecule(client, molecule, user->bundle_hash);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 7. Check (contract 9.7) + submit via ProposeMolecule. */
    error = knishio_client_submit_molecule(client, molecule, "ProposeMolecule",
                                           PROPOSE_MOLECULE_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    /* 8. Build result. */
    {
        knishio_transfer_result_t* res = knishio_calloc(1, sizeof(knishio_transfer_result_t));
        if (!res) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        if (response->success && response->molecular_hash) {
            res->success = true;
            res->molecular_hash = knishio_strdup(response->molecular_hash);
            res->response = response->data ? knishio_strdup(response->data) : NULL;
        } else {
            res->success = false;
            res->error_message = response->errors ?
                knishio_strdup(response->errors) :
                knishio_strdup("Burn failed");
        }
        *result = res;
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    knishio_molecule_free_deep(molecule);  /* the molecule owns the atoms it built */
    if (remainder_position) knishio_free(remainder_position);
    if (tok_position) knishio_free(tok_position);
    if (tok_amount) knishio_free(tok_amount);
    if (tok_address) knishio_free(tok_address);
    if (source) knishio_wallet_free(source);
    if (remainder) knishio_wallet_free(remainder);
    if (bw) knishio_wallet_free(bw);
    if (user) knishio_wallet_free(user);
    return error;
}

/* Declared in operations_internal.h: buffer operations and fusion spend through this.
 * Deposit spends the regular wallet (type NULL); withdraw the buffer wallet ("buffer",
 * contract 9.6). */
knishio_error_t knishio_resolve_funded_source(
    knishio_client_t* client,
    const char* token,
    const char* type,
    knishio_wallet_t** out_user,
    knishio_wallet_t** out_source
) {
    *out_user = NULL;
    *out_source = NULL;

    knishio_wallet_t* user = NULL;
    knishio_wallet_t* found = NULL;
    knishio_wallet_t* source = NULL;

    knishio_error_t error = knishio_client_get_source_wallet_continuid(client, "USER", &user);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    error = knishio_client_query_balance_wallet_of_type(client, token, type, &found);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    if (!found || !found->position || strlen(found->position) != 64) {
        error = KNISHIO_ERROR_BALANCE_INSUFFICIENT;  /* no wallet of this type holds the token */
        goto cleanup;
    }

    error = knishio_client_own_wallet_at(client, user->secret, token, found->position, found->address,
                                         &source);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    source->balance = found->balance;
    if (found->batch_id) {
        source->batch_id = knishio_strdup(found->batch_id);
    }
    /* The re-derived source has no units, so ownership moves from `found` as is. */
    source->token_units = found->token_units;
    source->token_unit_count = found->token_unit_count;
    found->token_units = NULL;
    found->token_unit_count = 0;

    *out_user = user;
    *out_source = source;
    user = NULL;
    source = NULL;

cleanup:
    if (found) knishio_wallet_free(found);
    if (source) knishio_wallet_free(source);
    if (user) knishio_wallet_free(user);
    return error;
}

/**
 * @brief Hash, sign, serialize and submit a molecule via ProposeMolecule
 *
 * Steps 7-9 of the canonical transfer path, factored out because both buffer operations
 * repeat them verbatim. Allocates *result on success.
 */
static knishio_error_t sign_and_propose(
    knishio_client_t* client,
    knishio_molecule_t* molecule,
    const char* signing_bundle,
    knishio_transfer_result_t** result
) {
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_molecule_generate_hash(molecule);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_client_sign_molecule(client, molecule, signing_bundle);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    error = knishio_client_submit_molecule(client, molecule, "ProposeMolecule",
                                           PROPOSE_MOLECULE_MUTATION, &response);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    {
        knishio_transfer_result_t* res = knishio_calloc(1, sizeof(knishio_transfer_result_t));
        if (!res) {
            error = KNISHIO_ERROR_MEMORY;
            goto cleanup;
        }
        if (response->success && response->molecular_hash) {
            res->success = true;
            res->molecular_hash = knishio_strdup(response->molecular_hash);
            res->response = response->data ? knishio_strdup(response->data) : NULL;
        } else {
            res->success = false;
            res->error_message = response->errors ?
                knishio_strdup(response->errors) :
                knishio_strdup("Buffer operation failed");
        }
        *result = res;
    }

cleanup:
    if (response) knishio_graphql_response_free(response);
    return error;
}

/**
 * @brief Deposit tokens into a buffer
 *
 * Emits the canonical three atoms V(-balance) -> B(+amount) -> V(+remainder), matching JS
 * Molecule.initDepositBuffer and the other seven SDKs.
 *
 * This replaces an earlier, incompatible form: a single V atom of +amount with
 * metaType "buffer" and ad-hoc buffer_id/operation meta. That molecule used no B isotope,
 * did not conserve (one positive atom, nothing debited), and rendered the amount with
 * "%.8f" — KnishIO amounts are integer strings and "30.00000000" is rejected outright.
 * The buffer_id parameter had no analogue in the protocol and is gone; the buffer wallet
 * is derived here, as JS derives it inside initDepositBuffer.
 */
knishio_error_t knishio_client_deposit_buffer_token(
    knishio_client_t* client,
    const char* token,
    int64_t amount,
    knishio_transfer_result_t** result
) {
    if (!client || !token || amount <= 0 || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    knishio_wallet_t* user = NULL;
    knishio_wallet_t* source = NULL;
    knishio_wallet_t* buffer = NULL;
    knishio_wallet_t* remainder = NULL;
    char* buffer_position = NULL;
    char* remainder_position = NULL;
    knishio_molecule_t* molecule = NULL;

    knishio_error_t error = knishio_resolve_funded_source(client, token, NULL, &user, &source);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    if (source->balance < amount) {
        error = KNISHIO_ERROR_BALANCE_INSUFFICIENT;
        goto cleanup;
    }

    /* Buffer wallet: fresh position, same token and batchId as the source
     * (JS: Wallet.create({ secret, bundle, token: sourceWallet.token, batchId })). */
    if (!knishio_generate_position(&buffer_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&buffer, user->secret, token, buffer_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    if (source->batch_id) {
        buffer->batch_id = knishio_strdup(source->batch_id);
    }

    /* Remainder: the change from the full-balance debit returns to the source identity. */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, user->secret, token, remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    error = knishio_molecule_create(
        &molecule, user->secret, user->bundle_hash, source, remainder,
        knishio_client_get_cell_slug(client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_init_deposit_buffer(molecule, buffer, amount);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    error = sign_and_propose(client, molecule, user->bundle_hash, result);

cleanup:
    knishio_molecule_free_deep(molecule);  /* the molecule owns the atoms it built */
    if (buffer_position) knishio_free(buffer_position);
    if (remainder_position) knishio_free(remainder_position);
    if (remainder) knishio_wallet_free(remainder);
    if (buffer) knishio_wallet_free(buffer);
    if (source) knishio_wallet_free(source);
    if (user) knishio_wallet_free(user);
    return error;
}

/**
 * @brief Withdraw tokens from a buffer to a recipient bundle (contract 9.6)
 *
 * Emits B(-balance) -> V(+amount) -> B(+remainder), matching JS
 * Molecule.initWithdrawBuffer. The source is the identity's BUFFER wallet
 * (Balance(token, type: "buffer")), never the regular wallet: validator 0.6.1 rejects a B debit
 * from a non-buffer row. The recipient is an addressless wallet keyed by bundle (its V atom's
 * metaId is the RECIPIENT's bundle) with a fresh batch id only when the source has one; the
 * remainder B atom goes to a FRESH position keeping the source's batch id, so no value is
 * credited behind the consumed signing key. See init_buffer_common in molecule.c.
 */
knishio_error_t knishio_client_withdraw_buffer_token(
    knishio_client_t* client,
    const char* token,
    int64_t amount,
    const char* recipient_bundle,
    knishio_transfer_result_t** result
) {
    if (!client || !token || amount <= 0 || !recipient_bundle || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }

    knishio_wallet_t* user = NULL;
    knishio_wallet_t* source = NULL;
    knishio_wallet_t* recipient = NULL;
    knishio_wallet_t* remainder = NULL;
    char* remainder_position = NULL;
    knishio_molecule_t* molecule = NULL;

    knishio_error_t error = knishio_resolve_funded_source(client, token, "buffer", &user, &source);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    if (source->balance < amount) {
        error = KNISHIO_ERROR_BALANCE_INSUFFICIENT;
        goto cleanup;
    }

    /* Recipient = an addressless wallet for the recipient bundle: no secret, so empty
     * position/address; the validator credits one of that bundle's rows (or a shadow). */
    recipient = knishio_calloc(1, sizeof(knishio_wallet_t));
    if (!recipient) {
        error = KNISHIO_ERROR_MEMORY;
        goto cleanup;
    }
    recipient->token = knishio_strdup(token);
    recipient->bundle_hash = knishio_strdup(recipient_bundle);
    recipient->position = knishio_strdup("");
    recipient->address = knishio_strdup("");
    if (source->batch_id && !knishio_generate_position(&recipient->batch_id)) {
        error = KNISHIO_ERROR_CRYPTO;  /* fresh batch id, as JS initBatchId for a recipient */
        goto cleanup;
    }

    /* Remainder: a fresh position (JS sourceWallet.createRemainder), keeping the source's batch. */
    if (!knishio_generate_position(&remainder_position)) {
        error = KNISHIO_ERROR_CRYPTO;
        goto cleanup;
    }
    error = knishio_wallet_create_with_mlkem_param(&remainder, user->secret, token, remainder_position,
                                                   knishio_client_successor_ots_version(client, source->ots_version),
                                                   knishio_client_mlkem_param(client))
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    if (source->batch_id) {
        remainder->batch_id = knishio_strdup(source->batch_id);
    }

    error = knishio_molecule_create(
        &molecule, user->secret, user->bundle_hash, source, remainder,
        knishio_client_get_cell_slug(client), NULL
    );
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }
    error = knishio_molecule_init_withdraw_buffer(molecule, recipient, amount);
    if (error != KNISHIO_SUCCESS) {
        goto cleanup;
    }

    error = sign_and_propose(client, molecule, user->bundle_hash, result);

cleanup:
    knishio_molecule_free_deep(molecule);  /* the molecule owns the atoms it built */
    if (remainder_position) knishio_free(remainder_position);
    if (remainder) knishio_wallet_free(remainder);
    if (recipient) knishio_wallet_free(recipient);
    if (source) knishio_wallet_free(source);
    if (user) knishio_wallet_free(user);
    return error;
}

/* Result management functions */

void knishio_transfer_result_free(knishio_transfer_result_t* result) {
    if (!result) return;
    
    knishio_free(result->molecular_hash);
    knishio_free(result->response);
    knishio_free(result->error_message);
    knishio_free(result);
}

/* Result accessor functions */

bool knishio_transfer_result_is_success(const knishio_transfer_result_t* result) {
    return result ? result->success : false;
}

const char* knishio_transfer_result_get_hash(const knishio_transfer_result_t* result) {
    return result ? result->molecular_hash : NULL;
}
