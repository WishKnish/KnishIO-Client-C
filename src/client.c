#include "knishio/knishio.h"
#include "knishio/auth_token.h"
#include "knishio/client_ops.h"
#include "knishio/wallet.h"
#include "knishio/http.h"
#include "knishio/graphql.h"
#include "knishio/json/builder.h"
#include "knishio/json/parser.h"
#include "knishio/crypto/cipher_hash.h"
#include "knishio/utils/memory.h"
#include "knishio/utils/encoding.h"
#include "knishio/error/context.h"
#include "client_internal.h"
#include "graphql_internal.h"
#include "operations/operations_internal.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/evp.h>

/* cJSON (same include guard as src/json/parser.c) for the PQ-transport wrap/unwrap. */
#ifdef __has_include
  #if __has_include(<cjson/cJSON.h>)
    #include <cjson/cJSON.h>
  #elif __has_include(<cJSON.h>)
    #include <cJSON.h>
  #endif
#else
  #include <cjson/cJSON.h>
#endif

/* PQ-transport (Phase E): whether an outgoing operation should be wrapped in CipherHash. Bypass
 * (plaintext): __schema/ContinuId queries, the AccessToken mutation, and the U-isotope
 * ProposeMolecule (auth bootstrap). Mirrors the validator/other-SDK bypass set. The validator
 * keys its bypass on the root field (ContinuId); the SDK's own ContinuId operation is named
 * QueryContinuId (operations/wallet.c), and the profile login sends it before it has keys. */
static bool cipher_should_encrypt(const knishio_graphql_operation_t* op) {
    if (!op || !op->name) {
        return true;
    }
    if (strcmp(op->name, "__schema") == 0 || strcmp(op->name, "ContinuId") == 0
        || strcmp(op->name, "QueryContinuId") == 0) {
        return false;
    }
    if (strcmp(op->name, "AccessToken") == 0) {
        return false;
    }
    if (strcmp(op->name, "ProposeMolecule") == 0 && op->variables_json) {
        cJSON* v = cJSON_Parse(op->variables_json);
        bool is_u = false;
        if (v) {
            cJSON* mol = cJSON_GetObjectItem(v, "molecule");
            cJSON* atoms = mol ? cJSON_GetObjectItem(mol, "atoms") : NULL;
            cJSON* a0 = (atoms && cJSON_IsArray(atoms)) ? cJSON_GetArrayItem(atoms, 0) : NULL;
            cJSON* iso = a0 ? cJSON_GetObjectItem(a0, "isotope") : NULL;
            if (cJSON_IsString(iso) && strcmp(cJSON_GetStringValue(iso), "U") == 0) {
                is_u = true;
            }
            cJSON_Delete(v);
        }
        if (is_u) {
            return false;
        }
    }
    return true;
}

/* Validator key pin: the lowercase hex SHA-256 of the raw ML-KEM key bytes, the validator's
 * kem_fingerprint rule. Messages are shared with every SDK. */
#define KNISHIO_KEY_FINGERPRINT_HEX_LEN 64
static const char PIN_FORMAT_MESSAGE[] = "validatorKeyFingerprint must be 64 hex characters";
static const char PIN_MISMATCH_MESSAGE[] = "Validator ML-KEM key does not match the pinned fingerprint";
static const char PIN_ABSENT_MESSAGE[] = "Validator sent no ML-KEM key; a fingerprint is pinned";
static const char HEX_DIGITS[] = "0123456789abcdef";

/* Hands an error message to the global error handler (knishio_set_error_handler). */
static void report_client_error(knishio_error_t code, const char* message) {
    knishio_error_context_t* ctx = KNISHIO_ERROR_CREATE(code, message);
    knishio_trigger_error_handler(ctx);
    knishio_error_context_destroy(ctx);
}

/* Lowercase value of a hex digit, or '\0' for anything else. */
static char lower_hex_digit(char c) {
    if (c >= 'A' && c <= 'F') {
        return (char)(c - 'A' + 'a');
    }
    return ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) ? c : '\0';
}

/* True when key_b64 is the canonical base64 of a key whose SHA-256 is the pinned fingerprint.
 * Strict decoding: the string must re-encode to itself, so a non-canonical encoding of the
 * pinned bytes (stray padding, non-zero trailing bits) is a mismatch. */
static bool key_matches_pin(const char* key_b64, const char* pin) {
    unsigned char* raw = NULL;
    size_t raw_len = 0;
    char* canonical = NULL;
    bool match = false;
    if (knishio_base64_decode(key_b64, &raw, &raw_len) && raw_len > 0
        && knishio_base64_encode(raw, raw_len, &canonical) && strcmp(canonical, key_b64) == 0) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int digest_len = 0;
        if (EVP_Digest(raw, raw_len, digest, &digest_len, EVP_sha256(), NULL) == 1
            && digest_len * 2 == KNISHIO_KEY_FINGERPRINT_HEX_LEN) {
            char hex[KNISHIO_KEY_FINGERPRINT_HEX_LEN + 1];
            for (unsigned int i = 0; i < digest_len; i++) {
                hex[2 * i] = HEX_DIGITS[(unsigned int)digest[i] >> 4U];
                hex[(2 * i) + 1] = HEX_DIGITS[(unsigned int)digest[i] & 0x0fU];
            }
            hex[KNISHIO_KEY_FINGERPRINT_HEX_LEN] = '\0';
            match = strcmp(hex, pin) == 0;
        }
    }
    if (raw) knishio_free(raw);
    if (canonical) knishio_free(canonical);
    return match;
}

/* KNISHIO_SUCCESS when no pin is set or key_b64 matches it; otherwise reports the reason and
 * returns KNISHIO_ERROR_AUTHORIZATION_REJECTED. */
static knishio_error_t check_validator_key(const knishio_client_t* client, const char* key_b64) {
    if (client->validator_key_fingerprint[0] == '\0') {
        return KNISHIO_SUCCESS;
    }
    if (!key_b64 || key_b64[0] == '\0') {
        report_client_error(KNISHIO_ERROR_AUTHORIZATION_REJECTED, PIN_ABSENT_MESSAGE);
        return KNISHIO_ERROR_AUTHORIZATION_REJECTED;
    }
    if (!key_matches_pin(key_b64, client->validator_key_fingerprint)) {
        report_client_error(KNISHIO_ERROR_AUTHORIZATION_REJECTED, PIN_MISMATCH_MESSAGE);
        return KNISHIO_ERROR_AUTHORIZATION_REJECTED;
    }
    return KNISHIO_SUCCESS;
}

/* Client management implementations */
knishio_error_t knishio_client_create(knishio_client_t **client, const knishio_client_config_t *config) {
    if (client == NULL || config == NULL) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (config->mlkem_parameter_set != 0 &&
        config->mlkem_parameter_set != 1024 &&
        config->mlkem_parameter_set != 768) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (config->ots_version != 0 && !knishio_check_ots_version(config->ots_version)) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    
    knishio_client_t *new_client = knishio_malloc(sizeof(knishio_client_t));
    if (new_client == NULL) {
        return KNISHIO_ERROR_MEMORY;
    }
    
    // Initialize fields
    new_client->uri = config->uri ? knishio_strdup(config->uri) : NULL;
    new_client->cell_slug = config->cell_slug ? knishio_strdup(config->cell_slug) : NULL;
    new_client->auth_token = NULL;
    new_client->insecure_tls = config->insecure_tls;
    new_client->initialized = false;
    new_client->cipher_enabled = false;
    new_client->cipher_server_pubkey = NULL;
    new_client->cipher_wallet = NULL;
    new_client->mlkem_parameter_set = (config->mlkem_parameter_set == 768) ? 768 : 1024;
    new_client->ots_version = config->ots_version == 0 ? KNISHIO_OTS_V2 : config->ots_version;
    new_client->validator_key_fingerprint[0] = '\0';
    /* The ML-KEM set stays on this client (wallets it builds get it via knishio_client_new_wallet);
     * the process-wide wallet default is not touched, so other clients are unaffected. */
    // Initialize authentication state
    memset(&new_client->auth_state, 0, sizeof(knishio_client_auth_state_t));
    new_client->auth_state.refresh_threshold_ms = 300000; // 5 minutes default
    
    // Create HTTP client
    knishio_error_t http_result = knishio_http_client_create(&new_client->http_client, config->uri);
    if (http_result != KNISHIO_SUCCESS) {
        knishio_client_destroy(new_client);
        return http_result;
    }

    /* Opt-in insecure TLS (dev/self-signed validators); default keeps verification ON */
    if (config->insecure_tls) {
        knishio_http_client_set_ssl_verify(new_client->http_client, false);
    }

    new_client->initialized = true;
    *client = new_client;
    return KNISHIO_SUCCESS;
}

void knishio_client_destroy(knishio_client_t *client) {
    if (client == NULL) {
        return;
    }
    
    // Clean up HTTP client
    if (client->http_client) {
        knishio_http_client_free(client->http_client);
    }
    
    // Clean up auth token
    if (client->auth_token) {
        knishio_auth_token_cleanup(client->auth_token);
    }
    
    // Clean up authentication state
    if (client->auth_state.current_token) {
        knishio_auth_token_cleanup(client->auth_state.current_token);
    }
    if (client->auth_state.secret) {
        knishio_secure_free(client->auth_state.secret, strlen(client->auth_state.secret));
        client->auth_state.secret = NULL;
    }
    if (client->auth_state.bundle_hash) {
        free(client->auth_state.bundle_hash);
        client->auth_state.bundle_hash = NULL;
    }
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
    if (client->auth_state.cell_slug) {
        knishio_free(client->auth_state.cell_slug);
    }
    
    // Clean up strings
    knishio_free(client->uri);
    knishio_free(client->cell_slug);

    // Clean up PQ-transport cipher context
    if (client->cipher_server_pubkey) knishio_free(client->cipher_server_pubkey);
    if (client->cipher_wallet) knishio_wallet_free(client->cipher_wallet);


    // Free the client structure
    knishio_free(client);
}

/* Authentication function implementations */

knishio_error_t knishio_client_set_auth_token(knishio_client_t *client,
                                              knishio_auth_token_t *auth_token) {
    if (!client) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    
    if (!client->initialized || !client->http_client) {
        return KNISHIO_ERROR_INVALID_STATE; // Client not properly initialized
    }
    
    // Clear existing auth token
    if (client->auth_token) {
        knishio_auth_token_cleanup(client->auth_token);
        client->auth_token = NULL;
    }
    
    // Set new auth token
    client->auth_token = auth_token;
    
    // Update HTTP client with auth token
    if (auth_token) {
        const char *token = knishio_auth_token_get_token(auth_token);
        const char *pubkey = knishio_auth_token_get_pubkey(auth_token);
        
        if (token) {
            knishio_error_t result = knishio_http_client_set_auth_token(client->http_client, token);
            if (result != KNISHIO_SUCCESS) {
                return result;
            }
        }
        
        if (pubkey) {
            knishio_error_t result = knishio_http_client_set_auth_pubkey(client->http_client, pubkey);
            if (result != KNISHIO_SUCCESS) {
                return result;
            }
        }
    } else {
        knishio_http_client_clear_auth(client->http_client);
    }
    
    return KNISHIO_SUCCESS;
}

knishio_auth_token_t* knishio_client_get_auth_token(const knishio_client_t* client) {
    if (!client) {
        return NULL;
    }

    return client->auth_token;
}

const char* knishio_client_get_cell_slug(const knishio_client_t* client) {
    return client ? client->cell_slug : NULL;
}

knishio_error_t knishio_client_set_cell_slug(knishio_client_t* client, const char* cell_slug) {
    if (!client) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    /* Copy first: cell_slug may be the client's own current value. */
    char* copy = NULL;
    if (cell_slug) {
        copy = knishio_strdup(cell_slug);
        if (!copy) {
            return KNISHIO_ERROR_MEMORY;
        }
    }
    knishio_free(client->cell_slug);
    client->cell_slug = copy;
    return KNISHIO_SUCCESS;
}

knishio_error_t knishio_client_clear_auth(knishio_client_t *client) {
    if (!client) {
        return KNISHIO_ERROR_NULL_POINTER;
    }
    
    // Clear auth token
    if (client->auth_token) {
        knishio_auth_token_cleanup(client->auth_token);
        client->auth_token = NULL;
    }
    
    // Clear HTTP client auth
    if (client->http_client) {
        knishio_http_client_clear_auth(client->http_client);
    }

    return KNISHIO_SUCCESS;
}

/* Borrow client->http_client in a stack knishio_graphql_client_t so every operation shares the
 * client's idle libcurl handle pool and keep-alive connections (and inherits insecure_tls and
 * X-Auth-Token set on client->http_client). Every client operation goes through here: the two
 * structs have different layouts, so a client must never be passed to knishio_graphql_execute
 * directly. */
knishio_error_t knishio_client_execute_graphql(
    knishio_client_t* client,
    const knishio_graphql_operation_t* operation,
    knishio_graphql_response_t** response
) {
    knishio_dispatch_t dispatch = {0};
    return knishio_client_execute_dispatch(client, operation, &dispatch, response);
}

knishio_error_t knishio_client_execute_dispatch(
    knishio_client_t* client,
    const knishio_graphql_operation_t* operation,
    knishio_dispatch_t* dispatch,
    knishio_graphql_response_t** response
) {
    if (!client || !operation || !response) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (!client->initialized || !client->uri || !client->http_client) {
        return KNISHIO_ERROR_INVALID_STATE;
    }

    knishio_graphql_client_t gql = {
        .http_client = client->http_client,
        .endpoint_url = client->uri,
        .cell_slug = client->cell_slug,
        .auth_token = client->auth_token,
        .debug_mode = false
    };
    if (!dispatch->recovery_digest) {
        knishio_forget_last_unexecuted();  /* another request than the molecule's: a new operation */
    }
    /* PQ-transport Phase E: wrap the operation in the ML-KEM CipherHash envelope when encryption is
     * enabled + the operation isn't bypassed. Encrypt the FULL body string (the validator recovers
     * it as a JSON string value and parses the inner request).
     *
     * Decide the bypass FIRST, then demand the keys: a bypassed operation (`__schema`, `ContinuId`,
     * `AccessToken`, U-isotope `ProposeMolecule`) must still go out in plaintext or the auth
     * bootstrap would deadlock encrypting to a server pubkey it has not learned yet. Anything else
     * on an encryption-enabled client fails closed — both when the transport keys are missing and
     * when the envelope cannot be built — rather than silently downgrading to plaintext (matches
     * PHP Cipher.php / Kotlin HttpClient). */
    bool encrypted_request = false;
    char* body = NULL;
    char* envelope = NULL;
    char* cipher_vars = NULL;
    knishio_graphql_operation_t cipher_op;
    const knishio_graphql_operation_t* exec_op = operation;

    if (client->cipher_enabled && !dispatch->plaintext && cipher_should_encrypt(operation)) {
        if (!client->cipher_wallet || !client->cipher_server_pubkey
            || client->cipher_server_pubkey[0] == '\0') {
            /* Authorized wallet / server public key missing — never send this in the clear.
             * An empty advertised key counts as missing (parity with JS/TS `!serverPubkey`). */
            return KNISHIO_ERROR_INVALID_STATE;
        }
        /* The server key must be the client's own ML-KEM parameter set (JS Wallet.encryptMessage,
         * Wallet.js:684-686): never encapsulate a 1024 client's traffic at 768, or vice versa. */
        {
            unsigned char* raw = NULL;
            size_t raw_len = 0;
            const bool decoded = knishio_base64_decode(client->cipher_server_pubkey, &raw, &raw_len);
            free(raw);
            const size_t expected = (client->mlkem_parameter_set == 768) ? 1184 : 1568;
            if (!decoded || raw_len != expected) {
                return KNISHIO_ERROR_CRYPTO;
            }
        }
        cJSON* body_json = cJSON_CreateObject();
        if (body_json) {
            cJSON_AddStringToObject(body_json, "query", operation->query ? operation->query : "");
            if (operation->variables_json) {
                cJSON* v = cJSON_Parse(operation->variables_json);
                cJSON_AddItemToObject(body_json, "variables", v ? v : cJSON_CreateObject());
            }
            const bool complete = !dispatch->recovery_digest
                || cJSON_AddStringToObject(cJSON_AddObjectToObject(body_json, "extensions"),
                                           "knishioRecovery", dispatch->recovery_digest);
            body = complete ? cJSON_PrintUnformatted(body_json) : NULL;
            cJSON_Delete(body_json);
        }
        if (!body) {
            return KNISHIO_ERROR_CRYPTO;
        }
        if (knishio_cipher_hash_encrypt(body, client->cipher_server_pubkey, &envelope) != KNISHIO_SUCCESS
            || !envelope) {
            free(body);
            if (envelope) free(envelope);
            return KNISHIO_ERROR_CRYPTO;
        }
        cJSON* cv = cJSON_CreateObject();
        if (cv) {
            cJSON_AddStringToObject(cv, "Hash", envelope);
            cipher_vars = cJSON_PrintUnformatted(cv);
            cJSON_Delete(cv);
        }
        if (!cipher_vars) {
            free(body);
            free(envelope);
            return KNISHIO_ERROR_CRYPTO;
        }
        cipher_op.name = "CipherHash";
        cipher_op.query = KNISHIO_CIPHER_HASH_QUERY;
        cipher_op.variables_json = cipher_vars;
        cipher_op.requires_auth = operation->requires_auth;
        cipher_op.is_mutation = false;  /* CipherHash is a query op */
        exec_op = &cipher_op;
        encrypted_request = true;
    }

    /* The receipt digest of an encrypted request is inside the envelope, never next to it. */
    const char* recovery_digest = dispatch->recovery_digest;
    if (encrypted_request) {
        dispatch->recovery_digest = NULL;
    }
    knishio_error_t error = knishio_graphql_execute_dispatch(&gql, exec_op, operation->is_mutation, dispatch, response);
    dispatch->recovery_digest = recovery_digest;

    /* Decrypt the CipherHash response envelope back to the inner GraphQL response JSON and derive
     * success, errors and molecularHash from THAT, as the ORIGINAL operation: the envelope reply
     * came back for a CipherHash query, so it carries neither the inner errors nor the hash. The
     * validator encrypts the response OBJECT, so the decrypted plaintext is the inner response
     * JSON directly (no JSON-decode). A reply that does not decrypt fails closed, keeping any
     * GraphQL errors the envelope itself carried. */
    if (error == KNISHIO_SUCCESS && encrypted_request && *response) {
        char* inner = NULL;
        cJSON* root = (*response)->data ? cJSON_Parse((*response)->data) : NULL;
        cJSON* data = root ? cJSON_GetObjectItem(root, "data") : NULL;
        cJSON* ch = data ? cJSON_GetObjectItem(data, "CipherHash") : NULL;
        cJSON* hash = ch ? cJSON_GetObjectItem(ch, "hash") : NULL;
        if (cJSON_IsString(hash)
            && knishio_cipher_hash_decrypt(cJSON_GetStringValue(hash), client->cipher_wallet,
                                           &inner) != KNISHIO_SUCCESS && inner) {
            free(inner);
            inner = NULL;
        }
        if (root) cJSON_Delete(root);

        if (inner) {
            knishio_graphql_response_apply_body(*response, inner, operation->is_mutation);
            free(inner);
        } else {
            (*response)->success = false;
            dispatch->unreadable = true;
            if (!(*response)->errors) {
                (*response)->errors =
                    knishio_strdup("[{\"message\":\"CipherHash response could not be decrypted\"}]");
            }
        }
    }

    if (body) free(body);
    if (envelope) free(envelope);
    if (cipher_vars) free(cipher_vars);

    return error;
}

knishio_error_t knishio_client_set_cipher_context(knishio_client_t* client,
                                                  const char* server_pubkey_b64,
                                                  const knishio_wallet_t* source_wallet) {
    if (!client || !source_wallet
        || (!server_pubkey_b64 && client->validator_key_fingerprint[0] == '\0')) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    /* Replace any prior context. */
    if (client->cipher_server_pubkey) { knishio_free(client->cipher_server_pubkey); client->cipher_server_pubkey = NULL; }
    if (client->cipher_wallet)        { knishio_wallet_free(client->cipher_wallet);  client->cipher_wallet = NULL; }

    /* A pinned validator key is checked before anything is stored: a refused key leaves no
     * transport key, so an encrypted client fails closed rather than using it or the old one. */
    knishio_error_t pin_error = check_validator_key(client, server_pubkey_b64);
    if (pin_error != KNISHIO_SUCCESS) {
        return pin_error;
    }

    client->cipher_server_pubkey = knishio_strdup(server_pubkey_b64);
    if (!client->cipher_server_pubkey) {
        return KNISHIO_ERROR_MEMORY;
    }

    /* Own a copy of the auth signing wallet's identity (AUTH, or USER for a login signed from the
     * ContinuID pointer). Re-deriving from (secret, token, position) at the source's OTS version is
     * deterministic, so the copy's ML-KEM keypair is byte-identical to the source wallet's — and
     * unlike a bare pubkey/privkey pair it also carries the KnishIO key the transport needs to
     * derive this wallet's OTHER ML-KEM identity for a legacy inbound envelope. */
    if (!source_wallet->secret || !source_wallet->token || !source_wallet->position) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    knishio_error_t error = knishio_wallet_create_with_ots_version(
        &client->cipher_wallet, source_wallet->secret, source_wallet->token, source_wallet->position,
        source_wallet->ots_version == 0 ? KNISHIO_OTS_V1 : source_wallet->ots_version)
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_CRYPTO;
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    if (knishio_wallet_get_mlkem_param(client->cipher_wallet)
        != knishio_wallet_get_mlkem_param(source_wallet)) {
        knishio_wallet_set_mlkem_param(client->cipher_wallet,
                                       knishio_wallet_get_mlkem_param(source_wallet));
    }
    if (!client->cipher_wallet->pubkey || !client->cipher_wallet->privkey_bytes) {
        knishio_wallet_free(client->cipher_wallet);
        client->cipher_wallet = NULL;
        return KNISHIO_ERROR_CRYPTO;
    }
    return KNISHIO_SUCCESS;
}

void knishio_client_set_encryption(knishio_client_t* client, bool encrypt) {
    if (client) {
        client->cipher_enabled = encrypt;
    }
}

void knishio_client_switch_encryption(knishio_client_t* client, bool encrypt) {
    if (client) {
        client->cipher_enabled = encrypt;
    }
}
int knishio_client_get_mlkem_parameter_set(const knishio_client_t* client) {
    if (!client) return 1024;
    return (client->mlkem_parameter_set == 768) ? 768 : 1024;
}

void knishio_client_set_mlkem_parameter_set(knishio_client_t* client, int param_set) {
    if (client) {
        client->mlkem_parameter_set = (param_set == 768) ? 768 : 1024;
    }
}

int knishio_client_get_ots_version(const knishio_client_t* client) {
    return (client && client->ots_version == KNISHIO_OTS_V1) ? KNISHIO_OTS_V1 : KNISHIO_OTS_V2;
}

knishio_error_t knishio_client_set_ots_version(knishio_client_t* client, int ots_version) {
    if (!client || !knishio_check_ots_version(ots_version)) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    client->ots_version = ots_version;
    return KNISHIO_SUCCESS;
}

knishio_error_t knishio_client_set_validator_key_fingerprint(knishio_client_t* client,
                                                             const char* hex64) {
    if (!client) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    if (!hex64) {
        client->validator_key_fingerprint[0] = '\0';
        return KNISHIO_SUCCESS;
    }
    char lowered[KNISHIO_KEY_FINGERPRINT_HEX_LEN + 1];
    size_t length = 0;
    while (length < KNISHIO_KEY_FINGERPRINT_HEX_LEN && hex64[length] != '\0') {
        const char digit = lower_hex_digit(hex64[length]);
        if (digit == '\0') {
            break;
        }
        lowered[length++] = digit;
    }
    if (length != KNISHIO_KEY_FINGERPRINT_HEX_LEN || hex64[length] != '\0') {
        report_client_error(KNISHIO_ERROR_INVALID_ARGS, PIN_FORMAT_MESSAGE);
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    lowered[length] = '\0';
    memcpy(client->validator_key_fingerprint, lowered, sizeof(lowered));
    return KNISHIO_SUCCESS;
}

bool knishio_client_has_validator_key_pin(const knishio_client_t* client) {
    return client && client->validator_key_fingerprint[0] != '\0';
}

knishio_mlkem_param_t knishio_client_mlkem_param(const knishio_client_t* client) {
    return (client && client->mlkem_parameter_set == 768) ? KNISHIO_MLKEM_768 : KNISHIO_MLKEM_1024;
}