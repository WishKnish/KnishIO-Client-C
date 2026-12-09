/*
 * Encrypted transport must fail CLOSED (PQ-transport Phase E).
 *
 * knishio_client_execute_graphql used to gate the CipherHash envelope on
 * `cipher_enabled && cipher_server_pubkey && cipher_wallet && cipher_should_encrypt(op)` and, when
 * that was false, executed the operation as PLAINTEXT. It had a second downgrade too: when the
 * body could not be built, or knishio_cipher_hash_encrypt() itself failed, the `if (... ==
 * KNISHIO_SUCCESS)` fell through and the unencrypted operation still went out. The caller asked
 * for an encrypted transport and silently got none.
 *
 * PHP (Libraries/Cipher.php) and Kotlin (httpClient/HttpClient.kt) already raised
 * `Authorized wallet missing.` / `Server public key missing.` here. C has no exceptions, so the
 * equivalent is a returned error code: KNISHIO_ERROR_INVALID_STATE for missing transport keys,
 * KNISHIO_ERROR_CRYPTO when the envelope cannot be produced.
 *
 * The bypass set must keep working: the auth bootstrap (__schema, ContinuId, AccessToken,
 * U-isotope ProposeMolecule) cannot be encrypted, because the validator's public key is what it
 * is fetching. No validator is needed here — the URI is a closed loopback port, so a request that
 * IS attempted comes back as a transport failure rather than a fail-closed error code.
 */
#include "unity.h"
#include "knishio/knishio.h"
#include "knishio/client.h"
#include "knishio/client_ops.h"
#include "knishio/graphql.h"
#include "knishio/molecule.h"
#include "knishio/wallet.h"
#include "knishio/utils/memory.h"
#include "knishio/error/context.h"
#include "client_internal.h"
#include <stdio.h>
#include <string.h>

/* Closed loopback port: an attempted request fails fast instead of reaching a real validator. */
static const char* const TEST_URI = "http://127.0.0.1:1/graphql";

static knishio_client_t* make_encrypted_client(void) {
    knishio_client_config_t config = {0};
    config.uri = TEST_URI;
    config.cell_slug = "public";
    knishio_client_t* client = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_create(&client, &config));
    TEST_ASSERT_NOT_NULL(client);
    knishio_client_set_encryption(client, true);
    return client;
}

static knishio_graphql_operation_t balance_operation(void) {
    knishio_graphql_operation_t op = {0};
    op.name = "Balance";
    op.query = "query Balance { Balance(token: \"USER\") { address } }";
    op.variables_json = "{}";
    op.requires_auth = true;
    op.is_mutation = false;
    return op;
}

/* A non-bypassed operation with no transport keys must NOT be sent in the clear. */
void test_encrypted_transport_missing_keys_fails_closed(void) {
    knishio_client_t* client = make_encrypted_client();
    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_STATE, error);
    TEST_ASSERT_NULL(response);

    knishio_client_destroy(client);
}

/* An envelope that cannot be produced (malformed validator key) must NOT degrade to plaintext.
 * This is the second C-only defect: the old code tested the encrypt result for success and
 * simply carried on with the unencrypted body when it failed. */
void test_encrypted_transport_encryption_failure_fails_closed(void) {
    char* secret = NULL;
    TEST_ASSERT_TRUE(knishio_generate_secret("fail-closed-test-seed", 2048, &secret));

    knishio_wallet_t* wallet = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_wallet_create_simple(
                          &wallet, secret, "AUTH",
                          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    knishio_client_t* client = make_encrypted_client();
    /* Not an ML-KEM public key: encapsulation against it cannot succeed. */
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_cipher_context(client, "bm90LWEta2V5", wallet));

    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_CRYPTO, error);
    TEST_ASSERT_NULL(response);

    knishio_client_destroy(client);
    knishio_wallet_free(wallet);
    knishio_free(secret);
}

/* An empty advertised key is not a key: it must be reported as missing state (the caller has no
 * transport key), not as a crypto failure, and must match what JS/TS report for `""`. */
void test_encrypted_transport_empty_pubkey_is_missing(void) {
    char* secret = NULL;
    TEST_ASSERT_TRUE(knishio_generate_secret("empty-key-test-seed", 2048, &secret));

    knishio_wallet_t* wallet = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_wallet_create_simple(
                          &wallet, secret, "AUTH",
                          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    knishio_client_t* client = make_encrypted_client();
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_cipher_context(client, "", wallet));

    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_STATE, error);
    TEST_ASSERT_NULL(response);

    knishio_client_destroy(client);
    knishio_wallet_free(wallet);
    knishio_free(secret);
}

/* The auth bootstrap must still go out in plaintext, or an encrypted client could never
 * authenticate: it would be encrypting to a validator key it has not learned yet. */
void test_encrypted_transport_bypassed_operation_is_attempted(void) {
    knishio_client_t* client = make_encrypted_client();
    knishio_graphql_operation_t op = {0};
    op.name = "__schema";
    op.query = "query { __schema { types { name } } }";
    op.variables_json = "{}";
    op.requires_auth = false;
    op.is_mutation = false;
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    /* Whatever the closed port returns, it must not be one of the fail-closed codes — those
     * would mean the bypass had been swallowed by the encryption precondition. */
    TEST_ASSERT_NOT_EQUAL(KNISHIO_ERROR_INVALID_STATE, error);
    TEST_ASSERT_NOT_EQUAL(KNISHIO_ERROR_CRYPTO, error);

    if (response) {
        knishio_graphql_response_free(response);
    }
    knishio_client_destroy(client);
}

/* A plaintext client is unaffected: no keys, no encryption, request still attempted. */
void test_plaintext_client_is_unaffected(void) {
    knishio_client_config_t config = {0};
    config.uri = TEST_URI;
    config.cell_slug = "public";
    knishio_client_t* client = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_create(&client, &config));

    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;

    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    TEST_ASSERT_NOT_EQUAL(KNISHIO_ERROR_INVALID_STATE, error);
    TEST_ASSERT_NOT_EQUAL(KNISHIO_ERROR_CRYPTO, error);

    if (response) {
        knishio_graphql_response_free(response);
    }
    knishio_client_destroy(client);
}

/* JS Wallet.encryptMessage refuses a server key that is not the client's ML-KEM parameter set
 * (Wallet.js:684-686). A 1024 client handed a valid 1184-byte ML-KEM-768 key must fail closed
 * instead of silently encapsulating at 768. */
void test_encrypted_transport_wrong_parameter_set_fails_closed(void) {
    char* secret = NULL;
    TEST_ASSERT_TRUE(knishio_generate_secret("param-set-test-seed", 2048, &secret));
    knishio_wallet_t* auth_wallet = NULL;
    knishio_wallet_t* server_768 = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_wallet_create_simple(
        &auth_wallet, secret, "AUTH", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_wallet_create_simple(
        &server_768, secret, "USER", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"));
    TEST_ASSERT_TRUE(knishio_wallet_set_mlkem_param(server_768, KNISHIO_MLKEM_768));

    knishio_client_t* client = make_encrypted_client();
    TEST_ASSERT_EQUAL(1024, knishio_client_get_mlkem_parameter_set(client));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_cipher_context(client, server_768->pubkey, auth_wallet));

    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;
    knishio_error_t error = knishio_client_execute_graphql(client, &op, &response);

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_CRYPTO, error);
    TEST_ASSERT_NULL(response);

    knishio_client_destroy(client);
    knishio_wallet_free(auth_wallet);
    knishio_wallet_free(server_768);
    knishio_free(secret);
}

/* Creating a client with ML-KEM-768 must not change the wallets another (1024) client builds:
 * the parameter set belongs to the client, not to a process-wide default. */
void test_client_parameter_set_is_per_client(void) {
    char* secret = NULL;
    TEST_ASSERT_TRUE(knishio_generate_secret("per-client-param-seed", 2048, &secret));

    knishio_client_t* client_1024 = make_encrypted_client();
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_secret(client_1024, secret));

    knishio_client_config_t config = {0};
    config.uri = TEST_URI;
    config.mlkem_parameter_set = 768;
    knishio_client_t* client_768 = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_create(&client_768, &config));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_secret(client_768, secret));

    knishio_wallet_t* w1024 = NULL;
    knishio_wallet_t* w768 = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_get_source_wallet(client_1024, "USER", &w1024));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_get_source_wallet(client_768, "USER", &w768));
    TEST_ASSERT_EQUAL(KNISHIO_MLKEM_1024, knishio_wallet_get_mlkem_param(w1024));
    TEST_ASSERT_EQUAL(KNISHIO_MLKEM_768, knishio_wallet_get_mlkem_param(w768));
    TEST_ASSERT_EQUAL(KNISHIO_MLKEM_1024, knishio_wallet_get_default_mlkem_param());

    knishio_wallet_free(w1024);
    knishio_wallet_free(w768);
    knishio_client_destroy(client_1024);
    knishio_client_destroy(client_768);
    knishio_free(secret);
}

/* Validator key pin fixture, shared with every SDK: the standard base64 of 1,568 bytes of 0x01
 * ("AQEB" x 522, then "AQE=") and its SHA-256; the wrong fingerprint is that of 1,568 bytes of
 * 0x02. The key is spelled out here, not produced by the SDK's own encoder. */
#define PIN_KEY_GROUPS 522
static const char PIN_KEY_FINGERPRINT[] = "2580b8f4d43523776340a2895a99bcb943f42f6aa46ff7d35692ac7b2113aa8a";
static const char PIN_WRONG_FINGERPRINT[] = "804da2290fddcb44d163679b0f6f64eeff2b1fc47d44778075fbd3b4c85f178e";
static const char PIN_MISMATCH_MESSAGE[] = "Validator ML-KEM key does not match the pinned fingerprint";
static const char PIN_ABSENT_MESSAGE[] = "Validator sent no ML-KEM key; a fingerprint is pinned";
static const char PIN_FORMAT_MESSAGE[] = "validatorKeyFingerprint must be 64 hex characters";

static char pin_key[(PIN_KEY_GROUPS + 1) * 4 + 1];
static char captured_message[128];
static knishio_error_t captured_code;

static void capture_error(const knishio_error_context_t* context, void* user_data) {
    (void)user_data;
    captured_code = context->code;
    snprintf(captured_message, sizeof(captured_message), "%s", context->message ? context->message : "");
}

/* A client, an AUTH wallet to pass as the signing wallet, and a captured error handler. */
static knishio_client_t* pin_setup(const char* seed, char** secret, knishio_wallet_t** wallet) {
    for (size_t i = 0; i < PIN_KEY_GROUPS; i++) {
        memcpy(pin_key + (i * 4), "AQEB", 4);
    }
    memcpy(pin_key + ((size_t)PIN_KEY_GROUPS * 4), "AQE=", 5);
    captured_message[0] = '\0';
    captured_code = KNISHIO_SUCCESS;
    knishio_set_error_handler(capture_error, NULL);

    TEST_ASSERT_TRUE(knishio_generate_secret(seed, 2048, secret));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_wallet_create_simple(
        wallet, *secret, "AUTH", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    return make_encrypted_client();
}

static void pin_teardown(knishio_client_t* client, char* secret, knishio_wallet_t* wallet) {
    knishio_set_error_handler(NULL, NULL);
    knishio_client_destroy(client);
    knishio_wallet_free(wallet);
    knishio_free(secret);
}

/* (a) A key whose SHA-256 is the pinned fingerprint is stored; the pin is accepted in either case. */
void test_validator_key_pin_match_stores_key(void) {
    char* secret = NULL;
    knishio_wallet_t* wallet = NULL;
    knishio_client_t* client = pin_setup("pin-match-seed", &secret, &wallet);
    char upper[sizeof(PIN_KEY_FINGERPRINT)];
    for (size_t i = 0; i < sizeof(upper); i++) {
        upper[i] = (PIN_KEY_FINGERPRINT[i] >= 'a' && PIN_KEY_FINGERPRINT[i] <= 'f')
            ? (char)(PIN_KEY_FINGERPRINT[i] - 'a' + 'A') : PIN_KEY_FINGERPRINT[i];
    }

    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_validator_key_fingerprint(client, upper));
    TEST_ASSERT_EQUAL_STRING(PIN_KEY_FINGERPRINT, client->validator_key_fingerprint);
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_cipher_context(client, pin_key, wallet));
    TEST_ASSERT_EQUAL_STRING(pin_key, client->cipher_server_pubkey);
    TEST_ASSERT_NOT_NULL(client->cipher_wallet);
    TEST_ASSERT_EQUAL_STRING("", captured_message);

    pin_teardown(client, secret, wallet);
}

/* (b) A key that does not match is refused with the shared message, and no key is left stored:
 * neither the refused one nor the one an earlier sign-in stored. */
void test_validator_key_pin_mismatch_refuses(void) {
    char* secret = NULL;
    knishio_wallet_t* wallet = NULL;
    knishio_client_t* client = pin_setup("pin-mismatch-seed", &secret, &wallet);
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_cipher_context(client, pin_key, wallet));

    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_validator_key_fingerprint(client, PIN_WRONG_FINGERPRINT));
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_AUTHORIZATION_REJECTED,
                      knishio_client_set_cipher_context(client, pin_key, wallet));
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_AUTHORIZATION_REJECTED, captured_code);
    TEST_ASSERT_EQUAL_STRING(PIN_MISMATCH_MESSAGE, captured_message);
    TEST_ASSERT_NULL(client->cipher_server_pubkey);
    TEST_ASSERT_NULL(client->cipher_wallet);

    /* A non-canonical encoding of the pinned bytes is a mismatch too (strict decoding). */
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_validator_key_fingerprint(client, PIN_KEY_FINGERPRINT));
    pin_key[sizeof(pin_key) - 3] = 'F';  /* "AQE=" -> "AQF=": same bytes, non-zero trailing bits */
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_AUTHORIZATION_REJECTED,
                      knishio_client_set_cipher_context(client, pin_key, wallet));
    TEST_ASSERT_NULL(client->cipher_server_pubkey);

    /* The refused key never reaches the wire: the encrypted client fails closed. */
    knishio_graphql_operation_t op = balance_operation();
    knishio_graphql_response_t* response = NULL;
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_STATE, knishio_client_execute_graphql(client, &op, &response));
    TEST_ASSERT_NULL(response);

    pin_teardown(client, secret, wallet);
}

/* (c) With no pin (or a cleared one) any key is stored, as before. */
void test_validator_key_no_pin_stores_any_key(void) {
    char* secret = NULL;
    knishio_wallet_t* wallet = NULL;
    knishio_client_t* client = pin_setup("pin-none-seed", &secret, &wallet);
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_validator_key_fingerprint(client, PIN_WRONG_FINGERPRINT));
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_validator_key_fingerprint(client, NULL));

    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_cipher_context(client, pin_key, wallet));
    TEST_ASSERT_EQUAL_STRING(pin_key, client->cipher_server_pubkey);
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS, knishio_client_set_cipher_context(client, "bm90LWEta2V5", wallet));
    TEST_ASSERT_EQUAL_STRING("bm90LWEta2V5", client->cipher_server_pubkey);
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_ARGS, knishio_client_set_cipher_context(client, NULL, wallet));
    TEST_ASSERT_EQUAL_STRING("", captured_message);

    pin_teardown(client, secret, wallet);
}

/* (d) A pin with no key from the validator (absent or empty) is refused, not skipped. */
void test_validator_key_pin_absent_key_refuses(void) {
    char* secret = NULL;
    knishio_wallet_t* wallet = NULL;
    knishio_client_t* client = pin_setup("pin-absent-seed", &secret, &wallet);
    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_validator_key_fingerprint(client, PIN_KEY_FINGERPRINT));

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_AUTHORIZATION_REJECTED,
                      knishio_client_set_cipher_context(client, NULL, wallet));
    TEST_ASSERT_EQUAL_STRING(PIN_ABSENT_MESSAGE, captured_message);
    TEST_ASSERT_NULL(client->cipher_server_pubkey);

    captured_message[0] = '\0';
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_AUTHORIZATION_REJECTED,
                      knishio_client_set_cipher_context(client, "", wallet));
    TEST_ASSERT_EQUAL_STRING(PIN_ABSENT_MESSAGE, captured_message);
    TEST_ASSERT_NULL(client->cipher_server_pubkey);

    pin_teardown(client, secret, wallet);
}

/* (e) A malformed fingerprint is refused at configuration and the previous pin is kept. */
void test_validator_key_pin_malformed_fingerprint_refused(void) {
    char* secret = NULL;
    knishio_wallet_t* wallet = NULL;
    knishio_client_t* client = pin_setup("pin-format-seed", &secret, &wallet);
    char short_fp[sizeof(PIN_KEY_FINGERPRINT)];
    memcpy(short_fp, PIN_KEY_FINGERPRINT, sizeof(short_fp));
    short_fp[63] = '\0';

    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_ARGS, knishio_client_set_validator_key_fingerprint(client, short_fp));
    TEST_ASSERT_EQUAL_STRING(PIN_FORMAT_MESSAGE, captured_message);
    TEST_ASSERT_EQUAL_STRING("", client->validator_key_fingerprint);

    TEST_ASSERT_EQUAL(KNISHIO_SUCCESS,
                      knishio_client_set_validator_key_fingerprint(client, PIN_KEY_FINGERPRINT));
    char bad_fp[sizeof(PIN_KEY_FINGERPRINT) + 1];
    memcpy(bad_fp, PIN_KEY_FINGERPRINT, sizeof(PIN_KEY_FINGERPRINT));
    bad_fp[10] = 'g';
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_ARGS, knishio_client_set_validator_key_fingerprint(client, bad_fp));
    memcpy(bad_fp, PIN_KEY_FINGERPRINT, sizeof(PIN_KEY_FINGERPRINT));
    bad_fp[64] = 'a';
    bad_fp[65] = '\0';
    TEST_ASSERT_EQUAL(KNISHIO_ERROR_INVALID_ARGS, knishio_client_set_validator_key_fingerprint(client, bad_fp));
    TEST_ASSERT_EQUAL_STRING(PIN_KEY_FINGERPRINT, client->validator_key_fingerprint);

    pin_teardown(client, secret, wallet);
}

void test_encrypted_transport_suite(void) {
    RUN_TEST(test_encrypted_transport_missing_keys_fails_closed);
    RUN_TEST(test_encrypted_transport_encryption_failure_fails_closed);
    RUN_TEST(test_encrypted_transport_empty_pubkey_is_missing);
    RUN_TEST(test_encrypted_transport_bypassed_operation_is_attempted);
    RUN_TEST(test_plaintext_client_is_unaffected);
    RUN_TEST(test_encrypted_transport_wrong_parameter_set_fails_closed);
    RUN_TEST(test_client_parameter_set_is_per_client);
    RUN_TEST(test_validator_key_pin_match_stores_key);
    RUN_TEST(test_validator_key_pin_mismatch_refuses);
    RUN_TEST(test_validator_key_no_pin_stores_any_key);
    RUN_TEST(test_validator_key_pin_absent_key_refuses);
    RUN_TEST(test_validator_key_pin_malformed_fingerprint_refused);
}
