/**
 * @file continuid_head_reads.c
 * @brief Nothing is signed unless the ContinuID head was read.
 *
 * The one-time signing position of every USER-signed molecule comes from ContinuId(bundle, USER).
 * Up to 1.9.0 a failed read counted as a new identity, and the client signed at a constant
 * position: two writes under a failing validator used one one-time key twice. This test serves
 * every kind of failed read and requires an error, zero signatures and zero proposals, for each
 * operation that reads the head and for the profile login; an explicit null still starts a new
 * bundle, at a different random position each time.
 *
 * Signatures are counted by compiling the SDK's operation sources into this executable with
 * knishio_molecule_sign renamed to counted_molecule_sign (see CMakeLists.txt).
 */
#include "loopback_stub.h"

#include "knishio/knishio.h"
#include "knishio/atom.h"
#include "knishio/auth_token.h"
#include "knishio/client.h"
#include "knishio/client_ops.h"
#include "knishio/meta.h"
#include "knishio/molecule.h"
#include "knishio/operations/auth.h"
#include "knishio/operations/identity.h"
#include "knishio/operations/policy.h"
#include "knishio/operations/token.h"
#include "knishio/operations/transfer.h"
#include "knishio/operations/wallet.h"
#include "knishio/wallet.h"
#include "client_internal.h"

#undef knishio_molecule_sign
knishio_error_t knishio_molecule_sign(knishio_molecule_t *molecule, const char *bundle, bool anonymous, bool compressed);

static int g_failures = 0;
static int g_signatures = 0;

knishio_error_t counted_molecule_sign(knishio_molecule_t *molecule, const char *bundle, bool anonymous, bool compressed) {
    g_signatures++;
    return knishio_molecule_sign(molecule, bundle, anonymous, compressed);
}

static void check(bool ok, const char *name, const char *detail) {
    printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail ? " — " : "", detail ? detail : "");
    if (!ok) g_failures++;
}

static void quiet_errors(const knishio_error_context_t *ctx, void *user_data) {
    (void)ctx;
    (void)user_data;
}

/* ------------------------------------------------------------------ the stub's ledger */

static const char *const HEAD_POSITION = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
static const char *const TOKEN_POSITION = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
static const char *const NULL_HEAD = "{\"data\":{\"ContinuId\":null}}";

static char *g_secret = NULL;
static char *g_bundle = NULL;
static char *g_valid_head = NULL;

typedef struct {
    stub_action_t action;
    int status;
    const char *head_body;
} script_t;

static char *address_of(const char *token, const char *position) {
    knishio_wallet_t *w = NULL;
    char *address = NULL;
    if (knishio_wallet_create_simple(&w, g_secret, token, position) == KNISHIO_SUCCESS) address = strdup(w->address);
    knishio_wallet_free(w);
    return address;
}

/* {"data":{"ContinuId":{...}}}; a NULL field is left out. */
static char *head_reply(const char *token, const char *position, const char *address, const char *bundle) {
    cJSON *root = cJSON_CreateObject();
    cJSON *cid = cJSON_AddObjectToObject(cJSON_AddObjectToObject(root, "data"), "ContinuId");
    if (position) cJSON_AddStringToObject(cid, "position", position);
    if (address) cJSON_AddStringToObject(cid, "address", address);
    if (token) cJSON_AddStringToObject(cid, "tokenSlug", token);
    if (bundle) cJSON_AddStringToObject(cid, "bundleHash", bundle);
    cJSON_AddNullToObject(cid, "pubkey");
    cJSON_AddNullToObject(cid, "characters");
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return text;
}

/* The bundle's wallet for the token the Balance query names: "NFT" holds three units. */
static char *balance_reply(const char *body) {
    const bool units = strstr(body, "\"NFT\"") != NULL;
    const char *token = units ? "NFT" : "TOK";
    char *address = address_of(token, TOKEN_POSITION);
    cJSON *root = cJSON_CreateObject();
    cJSON *bal = cJSON_AddObjectToObject(cJSON_AddObjectToObject(root, "data"), "Balance");
    cJSON_AddStringToObject(bal, "address", address);
    cJSON_AddStringToObject(bal, "bundleHash", g_bundle);
    cJSON_AddStringToObject(bal, "tokenSlug", token);
    cJSON_AddNullToObject(bal, "batchId");
    cJSON_AddStringToObject(bal, "position", TOKEN_POSITION);
    cJSON_AddStringToObject(bal, "amount", units ? "3" : "1000");
    cJSON *list = cJSON_AddArrayToObject(bal, "tokenUnits");
    static const char *const ids[] = { "u1", "u2", "u3" };
    for (size_t i = 0; units && i < 3; i++) {
        cJSON *u = cJSON_CreateObject();
        cJSON_AddStringToObject(u, "id", ids[i]);
        cJSON_AddStringToObject(u, "name", ids[i]);
        cJSON_AddNullToObject(u, "metas");
        cJSON_AddItemToArray(list, u);
    }
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    free(address);
    return text;
}

static stub_reply_t serve_ledger(loopback_stub_t *stub, const char *body) {
    const script_t *script = stub->ctx;
    if (strstr(body, "QueryContinuId")) {
        if (script->action == STUB_TRUNCATE) {
            stub_reply_t cut = { STUB_TRUNCATE, 200, strdup(script->head_body), NULL };
            return cut;
        }
        return script->action == STUB_ANSWER ? stub_answer(script->status, script->head_body)
                                             : stub_fault(script->action);
    }
    char *text = NULL;
    if (strstr(body, "ProposeMolecule")) {
        text = stub_proposal_reply(body, "accepted", NULL, "{\"token\":\"jwt\"}", NULL);
    } else if (strstr(body, "QueryBalance")) {
        text = balance_reply(body);
    } else if (strstr(body, "QueryWalletList")) {
        text = strdup("{\"data\":{\"Wallet\":[{\"address\":null,\"bundleHash\":\"b\",\"tokenSlug\":\"TOK\",\"amount\":\"5\","
                      "\"position\":null,\"batchId\":\"batch-1\",\"isShadow\":true,\"tokenUnits\":[]}]}}");
    } else {
        text = strdup("{\"data\":{\"Token\":[]}}");
    }
    stub_reply_t reply = { STUB_ANSWER, 200, text, NULL };
    return reply;
}

/* A client of the stub holding the secret and a session token. */
static knishio_client_t *client_of(const loopback_stub_t *stub) {
    char uri[64];
    snprintf(uri, sizeof uri, "http://127.0.0.1:%u/graphql", (unsigned)stub->port);
    knishio_client_config_t config = { 0 };
    config.uri = uri;
    config.cell_slug = "public";
    knishio_client_t *client = NULL;
    knishio_auth_token_config_t token_config = { .token = "session", .expires_at = 4102444800LL, .pubkey = "" };
    knishio_auth_token_t *token = NULL;
    if (knishio_client_create(&client, &config) != KNISHIO_SUCCESS
        || knishio_client_set_secret(client, g_secret) != KNISHIO_SUCCESS
        || knishio_auth_token_create(&token, &token_config) != KNISHIO_SUCCESS
        || knishio_client_set_auth_token(client, token) != KNISHIO_SUCCESS) {
        fprintf(stderr, "cannot create a client\n");
        exit(2);
    }
    client->http_client->timeout_seconds = 1;
    return client;
}

/* ------------------------------------------------------------------ the operations */

/* Runs one operation; `n` varies the message. *produced is set when a result object came back. */
typedef knishio_error_t (*operation_t)(knishio_client_t *client, int n, bool *produced);

static knishio_error_t op_meta(knishio_client_t *client, int n, bool *produced) {
    char id[32];
    snprintf(id, sizeof id, "message-%d", n);
    char *hash = NULL;
    knishio_meta_t *meta = NULL;
    knishio_meta_create(&meta, "n", id);
    knishio_error_t e = knishio_client_create_meta(client, "note", id, &meta, 1, &hash);
    *produced = hash != NULL;
    knishio_free(hash);
    knishio_meta_free(meta);
    return e;
}

static knishio_error_t op_wallet(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_create_wallet_params_t p = { .token = "TOK" };
    knishio_create_wallet_result_t *r = NULL;
    knishio_error_t e = knishio_client_create_wallet(client, &p, &r);
    *produced = r != NULL;
    knishio_create_wallet_result_free(r);
    return e;
}

static knishio_error_t op_token(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_create_token_params_t p = { .token = "TOK", .name = "token", .amount = 10 };
    knishio_create_token_result_t *r = NULL;
    knishio_error_t e = knishio_client_create_token(client, &p, &r);
    *produced = r != NULL;
    knishio_create_token_result_free(r);
    return e;
}

static knishio_error_t done_tokens(knishio_error_t e, knishio_request_tokens_result_t *r, bool *produced) {
    *produced = r != NULL;
    knishio_request_tokens_result_free(r);
    return e;
}

static knishio_error_t op_request_tokens(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_request_tokens_params_t p = { .token = "TOK", .requested_amount = "10" };
    knishio_request_tokens_result_t *r = NULL;
    knishio_error_t e = knishio_client_request_tokens(client, &p, &r);
    return done_tokens(e, r, produced);
}

static knishio_error_t op_replenish(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_request_tokens_result_t *r = NULL;
    knishio_error_t e = knishio_client_replenish_token(client, "TOK", 5, NULL, 0, &r);
    return done_tokens(e, r, produced);
}

static knishio_error_t op_fuse(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    static const char *const fused[] = { "u1", "u2" };
    knishio_request_tokens_result_t *r = NULL;
    knishio_error_t e = knishio_client_fuse_token(client, NULL, "NFT", "u12", fused, 2, &r);
    return done_tokens(e, r, produced);
}

static knishio_error_t op_identifier(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_create_identifier_params_t p = { .type = "email", .contact = "a@example.com", .code = "1" };
    knishio_create_identifier_result_t *r = NULL;
    knishio_error_t e = knishio_client_create_identifier(client, &p, &r);
    *produced = r != NULL;
    knishio_create_identifier_result_free(r);
    return e;
}

static knishio_error_t op_claim(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_claim_shadow_wallet_params_t p = { .token = "TOK" };
    knishio_claim_shadow_wallet_result_t *r = NULL;
    knishio_error_t e = knishio_client_claim_shadow_wallet(client, &p, &r);
    *produced = r != NULL;
    knishio_claim_shadow_wallet_result_free(r);
    return e;
}

static knishio_error_t op_claims(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_claim_shadow_wallets_params_t p = { .token = "TOK" };
    knishio_claim_shadow_wallets_result_t *r = NULL;
    knishio_error_t e = knishio_client_claim_shadow_wallets(client, &p, &r);
    *produced = r && r->result_count > 0;
    knishio_claim_shadow_wallets_result_free(r);
    return e;
}

static knishio_error_t op_policy(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_create_policy_params_t p = { .meta_type = "profile", .meta_id = "p", .policy_json = "{\"read\":{\"name\":[\"all\"]}}" };
    knishio_create_policy_result_t *r = NULL;
    knishio_error_t e = knishio_client_create_policy(client, &p, &r);
    *produced = r != NULL;
    knishio_create_policy_result_free(r);
    return e;
}

static knishio_error_t op_rule(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_create_rule_params_t p = {
        .meta_type = "profile", .meta_id = "p",
        .rule_json = "[{\"condition\":[{\"key\":\"amount\",\"value\":\"1\",\"comparison\":\">=\"}],\"callback\":[{\"action\":\"reject\"}]}]",
        .policy_json = "{\"read\":{\"name\":[\"all\"]}}"
    };
    knishio_create_rule_result_t *r = NULL;
    knishio_error_t e = knishio_client_create_rule(client, &p, &r);
    *produced = r != NULL;
    knishio_create_rule_result_free(r);
    return e;
}

static knishio_error_t done_transfer(knishio_error_t e, knishio_transfer_result_t *r, bool *produced) {
    *produced = r != NULL;
    knishio_transfer_result_free(r);
    return e;
}

static const char *const OTHER_BUNDLE = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

static knishio_error_t op_transfer(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_transfer_params_t p = { .recipient = OTHER_BUNDLE, .token = "TOK", .amount = 1, .batch_id = "batch-2" };
    knishio_transfer_result_t *r = NULL;
    knishio_error_t e = knishio_client_transfer_tokens(client, &p, &r);
    return done_transfer(e, r, produced);
}

static knishio_error_t op_transfer_multi(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_transfer_recipient_t to[] = { { .bundle_hash = OTHER_BUNDLE, .amount = 1, .batch_id = "batch-3" } };
    knishio_transfer_multi_params_t p = { .token = "TOK", .recipients = to, .recipient_count = 1 };
    knishio_transfer_result_t *r = NULL;
    knishio_error_t e = knishio_client_transfer_tokens_multi(client, &p, &r);
    return done_transfer(e, r, produced);
}

static knishio_error_t op_burn(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_transfer_result_t *r = NULL;
    knishio_error_t e = knishio_client_burn_tokens(client, "TOK", 1, NULL, 0, &r);
    return done_transfer(e, r, produced);
}

static knishio_error_t op_deposit(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_transfer_result_t *r = NULL;
    knishio_error_t e = knishio_client_deposit_buffer_token(client, "TOK", 1, &r);
    return done_transfer(e, r, produced);
}

static knishio_error_t op_withdraw(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_transfer_result_t *r = NULL;
    knishio_error_t e = knishio_client_withdraw_buffer_token(client, "TOK", 1, OTHER_BUNDLE, &r);
    return done_transfer(e, r, produced);
}

static knishio_error_t op_login(knishio_client_t *client, int n, bool *produced) {
    (void)n;
    knishio_request_profile_auth_token_params_t p = { .secret = g_secret };
    knishio_request_profile_auth_token_result_t *r = NULL;
    knishio_error_t e = knishio_client_request_profile_auth_token(client, &p, &r);
    *produced = r != NULL;
    knishio_request_profile_auth_token_result_free(r);
    return e;
}

static const struct {
    const char *name;
    operation_t run;
} OPERATIONS[] = {
    { "createMeta", op_meta }, { "createWallet", op_wallet }, { "createToken", op_token },
    { "requestTokens", op_request_tokens }, { "replenishToken", op_replenish }, { "fuseToken", op_fuse },
    { "createIdentifier", op_identifier }, { "claimShadowWallet", op_claim }, { "claimShadowWallets", op_claims },
    { "createPolicy", op_policy },
    { "createRule", op_rule }, { "transferToken", op_transfer }, { "transferTokens", op_transfer_multi },
    { "burnTokens", op_burn }, { "depositBufferToken", op_deposit }, { "withdrawBufferToken", op_withdraw },
    { "profile login", op_login },
};
#define OPERATION_COUNT (sizeof OPERATIONS / sizeof OPERATIONS[0])

/* ------------------------------------------------------------------ cases */

/* `run` twice, with different messages, while the head read fails as scripted. */
static void expect_nothing_signed(const char *fault, const char *operation, operation_t run, script_t script) {
    loopback_stub_t stub;
    if (!stub_start(&stub, serve_ledger, &script)) { check(false, "stub starts", NULL); return; }
    knishio_client_t *client = client_of(&stub);
    g_signatures = 0;
    bool first_result = false, second_result = false;
    knishio_error_t first = run(client, 1, &first_result);
    knishio_error_t second = run(client, 2, &second_result);
    char name[128], detail[160];
    snprintf(name, sizeof name, "%s, twice, after: %s", operation, fault);
    snprintf(detail, sizeof detail, "errors=%d,%d head reads=%zu signatures=%d proposals=%zu", (int)first, (int)second,
             stub_count(&stub, "QueryContinuId"), g_signatures, stub_count(&stub, "ProposeMolecule"));
    check(first != KNISHIO_SUCCESS && second != KNISHIO_SUCCESS && !first_result && !second_result
              && stub_count(&stub, "QueryContinuId") >= 2 && g_signatures == 0
              && stub_count(&stub, "ProposeMolecule") == 0,
          name, detail);
    knishio_client_destroy(client);
    stub_stop(&stub);
}

static void case_fault_matrix(void) {
    printf("a failed head read stops the write and the login\n");
    char *address = address_of("USER", HEAD_POSITION);
    char *non_user = head_reply("AUTH", HEAD_POSITION, address, g_bundle);
    char *other_bundle = head_reply("USER", HEAD_POSITION, address, OTHER_BUNDLE);
    char *no_bundle = head_reply("USER", HEAD_POSITION, address, NULL);
    char *no_position = head_reply("USER", NULL, address, g_bundle);
    char *short_position = head_reply("USER", "a1a1", address, g_bundle);
    char *not_hex = head_reply("USER", "z1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", address, g_bundle);
    char *no_address = head_reply("USER", HEAD_POSITION, NULL, g_bundle);
    char *foreign_address = head_reply("USER", HEAD_POSITION, OTHER_BUNDLE, g_bundle);
    const struct { const char *name; script_t script; } faults[] = {
        { "HTTP 500 with a null head", { STUB_ANSWER, 500, NULL_HEAD } },
        { "HTTP 404 with a null head", { STUB_ANSWER, 404, NULL_HEAD } },
        { "errors plus a null head", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":null},\"errors\":[{\"message\":\"x\"}]}" } },
        { "errors that are not a list", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":null},\"errors\":{\"message\":\"x\"}}" } },
        { "missing field", { STUB_ANSWER, 200, "{\"data\":{}}" } },
        { "null data", { STUB_ANSWER, 200, "{\"data\":null}" } },
        { "misspelled field", { STUB_ANSWER, 200, "{\"data\":{\"continuID\":null}}" } },
        { "string head", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":\"\"}}" } },
        { "false head", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":false}}" } },
        { "zero head", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":0}}" } },
        { "list head", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":[]}}" } },
        { "empty wallet", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":{}}}" } },
        { "wallet of another token", { STUB_ANSWER, 200, non_user } },
        { "wallet of another bundle", { STUB_ANSWER, 200, other_bundle } },
        { "wallet without a bundle", { STUB_ANSWER, 200, no_bundle } },
        { "wallet without a position", { STUB_ANSWER, 200, no_position } },
        { "wallet with a short position", { STUB_ANSWER, 200, short_position } },
        { "wallet with a non-hex position", { STUB_ANSWER, 200, not_hex } },
        { "wallet without an address", { STUB_ANSWER, 200, no_address } },
        { "wallet the secret does not derive", { STUB_ANSWER, 200, foreign_address } },
        { "malformed JSON", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":null}" } },
        { "text after the JSON", { STUB_ANSWER, 200, "{\"data\":{\"ContinuId\":null}}<html>" } },
        { "a gateway page", { STUB_ANSWER, 200, "<html>gateway</html>" } },
        { "an empty reply", { STUB_ANSWER, 200, "" } },
        { "a reply cut short", { STUB_TRUNCATE, 200, NULL_HEAD } },
        { "a dropped connection", { STUB_DROP, 0, NULL } },
        { "a timeout", { STUB_STALL, 0, NULL } },
    };
    for (size_t i = 0; i < sizeof faults / sizeof faults[0]; i++) {
        expect_nothing_signed(faults[i].name, "createMeta", op_meta, faults[i].script);
        expect_nothing_signed(faults[i].name, "profile login", op_login, faults[i].script);
    }
    printf("every operation that reads the head stops on a failed read\n");
    for (size_t i = 0; i < OPERATION_COUNT; i++) {
        expect_nothing_signed("HTTP 500 with a null head", OPERATIONS[i].name, OPERATIONS[i].run, faults[0].script);
    }
    free(address);
    free(non_user);
    free(other_bundle);
    free(no_bundle);
    free(no_position);
    free(short_position);
    free(not_hex);
    free(no_address);
    free(foreign_address);
}

static void new_identity(void);

/* The same operations against a healthy validator: one signature, one accepted proposal. */
static void case_operations_work(void) {
    printf("control: with a valid head every operation signs once and proposes once\n");
    for (size_t i = 0; i < OPERATION_COUNT; i++) {
        new_identity();
        script_t script = { STUB_ANSWER, 200, g_valid_head };
        loopback_stub_t stub;
        if (!stub_start(&stub, serve_ledger, &script)) { check(false, "stub starts", NULL); return; }
        knishio_client_t *client = client_of(&stub);
        g_signatures = 0;
        bool produced = false;
        knishio_error_t e = OPERATIONS[i].run(client, 1, &produced);
        char detail[96];
        snprintf(detail, sizeof detail, "error=%d signatures=%d proposals=%zu", (int)e, g_signatures,
                 stub_count(&stub, "ProposeMolecule"));
        check(e == KNISHIO_SUCCESS && produced && g_signatures == 1 && stub_count(&stub, "ProposeMolecule") == 1,
              OPERATIONS[i].name, detail);
        knishio_client_destroy(client);
        stub_stop(&stub);
    }
}

/* The position createMeta signs at when the validator answers `head`. */
static void signing_position(const char *head, char out[80]) {
    script_t script = { STUB_ANSWER, 200, head };
    loopback_stub_t stub;
    out[0] = '\0';
    if (!stub_start(&stub, serve_ledger, &script)) { check(false, "stub starts", NULL); return; }
    knishio_client_t *client = client_of(&stub);
    bool produced = false;
    op_meta(client, 1, &produced);
    const stub_request_t *proposal = stub_last(&stub, "ProposeMolecule");
    if (proposal) stub_molecule_member(proposal->body, true, "position", out, 80);
    knishio_client_destroy(client);
    stub_stop(&stub);
}

static void case_signing_positions(void) {
    printf("control: signing positions\n");
    char at_head[80], first[80], second[80];
    new_identity();
    signing_position(g_valid_head, at_head);
    check(strcmp(at_head, HEAD_POSITION) == 0, "a valid head: signed at the served position", at_head);
    signing_position(NULL_HEAD, first);
    signing_position(NULL_HEAD, second);
    check(strlen(first) == 64 && strlen(second) == 64 && strcmp(first, second) != 0
              && strcmp(first, KNISHIO_FIXED_POSITION) != 0 && strcmp(second, KNISHIO_FIXED_POSITION) != 0,
          "an explicit null: two new bundles sign at two different random positions", first);
    signing_position("{\"data\":{\"ContinuId\":null},\"errors\":[]}", first);
    check(strlen(first) == 64, "an explicit null with an empty errors list is still an explicit null", NULL);
}

/* The process remembers every position it signed at, so each signing case has its own identity. */
static void new_identity(void) {
    static unsigned int count = 0;
    char seed[48];
    snprintf(seed, sizeof seed, "continuid-head-reads-%u", count++);
    cJSON_free(g_valid_head);
    knishio_free(g_bundle);
    knishio_free(g_secret);
    g_bundle = g_secret = NULL;
    if (!knishio_generate_secret(seed, 2048, &g_secret) || !knishio_generate_bundle_hash(g_secret, NULL, NULL, &g_bundle)) {
        exit(2);
    }
    char *address = address_of("USER", HEAD_POSITION);
    g_valid_head = head_reply("USER", HEAD_POSITION, address, g_bundle);
    free(address);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    knishio_set_error_handler(quiet_errors, NULL);

    case_operations_work();
    case_signing_positions();
    case_fault_matrix();

    cJSON_free(g_valid_head);
    knishio_free(g_bundle);
    knishio_free(g_secret);
    printf("%s (%d failure%s)\n", g_failures ? "FAIL" : "PASS", g_failures, g_failures == 1 ? "" : "s");
    return g_failures ? 1 : 0;
}
