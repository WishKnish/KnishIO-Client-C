/**
 * @file proposal_outcome.c
 * @brief A signed molecule is sent once, and a lost reply is an unknown outcome that can be resolved.
 *
 * Runs the client against a loopback validator that keeps a ledger: it stores each proposal with its
 * recovery digest, moves the ContinuID head, answers a known hash with "already exists", and offers
 * RecoverMolecule and moleculeStatus, or answers both with "Unknown field" as older validators do.
 * Faults apply to the next proposal, before or after the ledger took it.
 */
#include "loopback_stub.h"
#include "cipher_reply.h"

#include "knishio/knishio.h"
#include "knishio/auth_token.h"
#include "knishio/client.h"
#include "knishio/client_ops.h"
#include "knishio/crypto/shake256.h"
#include "knishio/graphql.h"
#include "knishio/meta.h"
#include "knishio/molecule.h"
#include "knishio/operations/auth.h"
#include "knishio/operations/identity.h"
#include "knishio/operations/recovery.h"
#include "knishio/operations/transfer.h"
#include "knishio/utils/logging.h"
#include "knishio/wallet.h"
#include "client_internal.h"
#include "http_internal.h"

#include <signal.h>
#include <strings.h>

/* src/proposal.c, compiled into this test, signs through recorded_molecule_sign; the test's own
 * signatures are a caller's and are not recorded. */
#undef knishio_molecule_sign
knishio_error_t knishio_molecule_sign(knishio_molecule_t *molecule, const char *bundle, bool anonymous, bool compressed);

static int g_failures = 0;

static void check(bool ok, const char *name, const char *detail) {
    printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail ? " — " : "", detail ? detail : "");
    if (!ok) g_failures++;
}

static bool same(const char *a, const char *b) {
    return a && b && strcmp(a, b) == 0;
}

/* ------------------------------------------------------------------ the signatures */

#define MAX_SIGNATURES 256
static struct { char position[80]; char hash[80]; } g_signed[MAX_SIGNATURES];
static size_t g_signed_count = 0;
static pthread_mutex_t g_signed_lock = PTHREAD_MUTEX_INITIALIZER;
static void *(*g_rival)(void *) = NULL;   /* runs once, just before the next signature */
static void *g_rival_arg = NULL;
static loopback_stub_t *g_unplug = NULL;  /* goes away right after the next signature */

knishio_error_t recorded_molecule_sign(knishio_molecule_t *molecule, const char *bundle, bool anonymous, bool compressed) {
    /* A second call runs to its end on another thread while this one is about to sign. */
    if (g_rival) {
        pthread_t thread;
        void *(*rival)(void *) = g_rival;
        g_rival = NULL;
        pthread_create(&thread, NULL, rival, g_rival_arg);
        pthread_join(thread, NULL);
    }
    const knishio_error_t e = knishio_molecule_sign(molecule, bundle, anonymous, compressed);
    pthread_mutex_lock(&g_signed_lock);
    if (e == KNISHIO_SUCCESS && g_signed_count < MAX_SIGNATURES) {
        snprintf(g_signed[g_signed_count].position, 80, "%s", molecule->atoms[0]->position);
        snprintf(g_signed[g_signed_count++].hash, 80, "%s", molecule->molecular_hash);
    }
    if (e == KNISHIO_SUCCESS && g_unplug) {
        stub_pause(g_unplug);
        g_unplug = NULL;
    }
    pthread_mutex_unlock(&g_signed_lock);
    return e;
}

/* No position was signed for two different molecules. */
static bool one_signature_per_position(void) {
    for (size_t i = 0; i < g_signed_count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (strcasecmp(g_signed[i].position, g_signed[j].position) == 0
                && strcmp(g_signed[i].hash, g_signed[j].hash) != 0) return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------ the validator */

static const char *const HEAD_POSITION = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
static const char *const TOKEN_POSITION = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
static const char *const OTHER_BUNDLE = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static const char *const ALREADY_EXISTS = "Molecule with this hash already exists";

/* A new identity for each ledger: the process remembers every position it signed at. */
static char *g_secret = NULL;
static char *g_bundle = NULL;

#define LEDGER_SIZE 32

typedef struct {
    char hash[80];
    char digest[80];
    const char *status;
} entry_t;

typedef struct {
    entry_t entries[LEDGER_SIZE];
    size_t count;
    char head_position[80];   /* "" is an identity that has not written */
    char head_address[80];

    /* The next proposals: the one numbered fault_at (1-based) gets `fault`. */
    size_t proposals;
    size_t fault_at;
    stub_reply_t (*fault)(const char *body);
    bool stored;              /* the ledger takes the faulty proposal before the reply is lost */
    const char *stored_status; /* status it gets; "accepted" by default */
    bool rejection_moves_head; /* as the validator does for an ordinary rejection */
    bool head_lags;           /* accepted molecules do not move the head that is read */

    bool old;                 /* knows neither RecoverMolecule nor moleculeStatus */
    bool stays_pending;       /* a recovery does not finish a pending molecule */
    size_t recoveries;
    size_t status_reads;
    char redirect[96];        /* a Location header line: every request is answered with 307 to it */

    const knishio_wallet_t *validator;   /* CipherHash key of an encrypted session */
    const char *session_pubkey;
    char *last_inner;                    /* the last request opened from an envelope */
} ledger_t;

static entry_t *entry_of(ledger_t *l, const char *hash) {
    for (size_t i = 0; i < l->count; i++) {
        if (strcmp(l->entries[i].hash, hash) == 0) return &l->entries[i];
    }
    return NULL;
}

static void variable(const cJSON *root, const char *name, char *out, size_t size) {
    const char *text = cJSON_GetStringValue(
        cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "variables"), name));
    snprintf(out, size, "%s", text ? text : "");
}

/* An accepted molecule moves the head to its last I atom's wallet. */
static void apply_head(ledger_t *l, const cJSON *root) {
    const cJSON *atoms = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(root, "variables"), "molecule"), "atoms");
    const cJSON *atom = NULL;
    cJSON_ArrayForEach(atom, atoms) {
        if (same(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(atom, "isotope")), "I")) {
            snprintf(l->head_position, sizeof l->head_position, "%s",
                     cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(atom, "position")));
            snprintf(l->head_address, sizeof l->head_address, "%s",
                     cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(atom, "walletAddress")));
        }
    }
}

static stub_reply_t propose(ledger_t *l, const char *body) {
    char hash[80];
    stub_molecule_member(body, false, "molecularHash", hash, sizeof hash);
    l->proposals++;
    const bool faulty = l->fault && l->proposals == l->fault_at;
    const bool known = entry_of(l, hash) != NULL;
    if (!known && (!faulty || l->stored) && l->count < LEDGER_SIZE) {
        cJSON *root = cJSON_Parse(body);
        entry_t *e = &l->entries[l->count++];
        const char *digest = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "extensions"), "knishioRecovery"));
        snprintf(e->hash, sizeof e->hash, "%s", hash);
        snprintf(e->digest, sizeof e->digest, "%s", digest ? digest : "");
        e->status = faulty && l->stored_status ? l->stored_status : "accepted";
        if ((strcmp(e->status, "accepted") == 0 && !l->head_lags)
            || (strcmp(e->status, "rejected") == 0 && l->rejection_moves_head)) {
            apply_head(l, root);
        }
        cJSON_Delete(root);
    }
    if (faulty) return l->fault(body);
    stub_reply_t reply = { STUB_ANSWER, 200, NULL, NULL };
    reply.body = known ? stub_proposal_reply(body, "rejected", ALREADY_EXISTS, NULL, NULL)
                       : stub_proposal_reply(body, "accepted", NULL, "{\"token\":\"jwt\"}", NULL);
    return reply;
}

static stub_reply_t status_reply(const char *field, const entry_t *e) {
    cJSON *root = cJSON_CreateObject();
    cJSON *data = cJSON_AddObjectToObject(root, "data");
    if (e) {
        cJSON *r = cJSON_AddObjectToObject(data, field);
        cJSON_AddStringToObject(r, "molecularHash", e->hash);
        cJSON_AddStringToObject(r, "status", e->status);
        if (strcmp(e->status, "rejected") == 0) cJSON_AddStringToObject(r, "reason", "ContinuID chain validation failed");
        else cJSON_AddNullToObject(r, "reason");
    } else {
        cJSON_AddNullToObject(data, field);
    }
    stub_reply_t reply = { STUB_ANSWER, 200, cJSON_PrintUnformatted(root), NULL };
    cJSON_Delete(root);
    return reply;
}

static stub_reply_t unknown_field(void) {
    return stub_answer(200, "{\"data\":null,\"errors\":[{\"message\":\"Unknown field on type\"}]}");
}

static stub_reply_t validate(loopback_stub_t *stub, const char *body);

/* Opens a CipherHash request, answers what is inside, and encrypts the answer to the session. */
static stub_reply_t open_envelope(loopback_stub_t *stub, const char *body) {
    ledger_t *l = stub->ctx;
    cJSON *root = cJSON_Parse(body);
    char *plain = NULL;
    const char *map = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "variables"), "Hash"));
    if (!map || knishio_cipher_hash_decrypt(map, l->validator, &plain) != KNISHIO_SUCCESS || !plain) {
        cJSON_Delete(root);
        return stub_answer(400, "{\"errors\":[{\"message\":\"unreadable envelope\"}]}");
    }
    cJSON *literal = cJSON_Parse(plain);
    free(l->last_inner);
    l->last_inner = strdup(cJSON_GetStringValue(literal) ? cJSON_GetStringValue(literal) : "");
    stub_reply_t reply = validate(stub, l->last_inner);
    if (reply.action == STUB_ANSWER && reply.status == 200 && reply.body) {
        char *sealed = encrypt_reply(reply.body, l->session_pubkey);
        cJSON *out = cJSON_CreateObject();
        cJSON_AddStringToObject(cJSON_AddObjectToObject(cJSON_AddObjectToObject(out, "data"), "CipherHash"), "hash",
                                sealed ? sealed : "");
        free(reply.body);
        reply.body = cJSON_PrintUnformatted(out);
        cJSON_Delete(out);
        free(sealed);
    }
    cJSON_Delete(literal);
    free(plain);
    cJSON_Delete(root);
    return reply;
}

static stub_reply_t validate(loopback_stub_t *stub, const char *body) {
    ledger_t *l = stub->ctx;
    if (l->redirect[0]) {
        stub_reply_t moved = stub_answer(307, "{\"data\":{\"ContinuId\":null}}");
        moved.header = l->redirect;
        return moved;
    }
    if (strstr(body, "CipherHash")) return open_envelope(stub, body);
    if (strstr(body, "QueryContinuId")) {
        if (!l->head_position[0]) return stub_answer(200, "{\"data\":{\"ContinuId\":null}}");
        char text[512];
        snprintf(text, sizeof text, "{\"data\":{\"ContinuId\":{\"position\":\"%s\",\"address\":\"%s\",\"tokenSlug\":\"USER\","
                 "\"bundleHash\":\"%s\",\"pubkey\":null,\"characters\":null}}}", l->head_position, l->head_address, g_bundle);
        return stub_answer(200, text);
    }
    if (strstr(body, "RecoverMolecule")) {
        l->recoveries++;
        if (l->old) return unknown_field();
        char hash[80], secret[80], text[256];
        cJSON *root = cJSON_Parse(body);
        variable(root, "molecularHash", hash, sizeof hash);
        variable(root, "recoverySecret", secret, sizeof secret);
        cJSON_Delete(root);
        entry_t *e = entry_of(l, hash);
        char *digest = NULL;
        snprintf(text, sizeof text, "knishio-recovery:v1:%s:%s", hash, secret);
        knishio_shake256_hash(text, 256, &digest);
        if (e && !same(e->digest, digest)) e = NULL;
        free(digest);
        if (e && strcmp(e->status, "pending") == 0 && !l->stays_pending) e->status = "accepted";
        return status_reply("RecoverMolecule", e);
    }
    if (strstr(body, "moleculeStatus")) {
        l->status_reads++;
        if (l->old) return unknown_field();
        if (!stub->has_auth) return stub_answer(401, "{\"errors\":[{\"message\":\"X-Auth-Token header is required\"}]}");
        char hash[80];
        cJSON *root = cJSON_Parse(body);
        variable(root, "hash", hash, sizeof hash);
        cJSON_Delete(root);
        return status_reply("moleculeStatus", entry_of(l, hash));
    }
    if (strstr(body, "ProposeMolecule")) return propose(l, body);
    if (strstr(body, "QueryBalance")) {
        knishio_wallet_t *w = NULL;
        knishio_wallet_create_simple(&w, g_secret, "TOK", TOKEN_POSITION);
        char text[640];
        snprintf(text, sizeof text, "{\"data\":{\"Balance\":{\"address\":\"%s\",\"bundleHash\":\"%s\",\"tokenSlug\":\"TOK\","
                 "\"batchId\":null,\"position\":\"%s\",\"amount\":\"1000\",\"characters\":\"BASE64\",\"tokenUnits\":[]}}}",
                 w ? w->address : "", g_bundle, TOKEN_POSITION);
        knishio_wallet_free(w);
        return stub_answer(200, text);
    }
    if (strstr(body, "QueryWalletList")) {
        return stub_answer(200, "{\"data\":{\"Wallet\":["
            "{\"tokenSlug\":\"TOK\",\"amount\":\"1\",\"batchId\":\"b1\",\"isShadow\":true,\"tokenUnits\":[]},"
            "{\"tokenSlug\":\"TOK\",\"amount\":\"1\",\"batchId\":\"b2\",\"isShadow\":true,\"tokenUnits\":[]},"
            "{\"tokenSlug\":\"TOK\",\"amount\":\"1\",\"batchId\":\"b3\",\"isShadow\":true,\"tokenUnits\":[]}]}}");
    }
    if (strstr(body, "DropMe")) return stub_fault(STUB_DROP);
    return stub_answer(200, "{\"data\":{\"__typename\":\"Query\"}}");
}

/* ------------------------------------------------------------------ faults */

static stub_reply_t f_drop(const char *body) { (void)body; return stub_fault(STUB_DROP); }
static stub_reply_t f_stall(const char *body) { (void)body; return stub_fault(STUB_STALL); }
static stub_reply_t f_truncate(const char *body) {
    stub_reply_t r = { STUB_TRUNCATE, 200, stub_proposal_reply(body, "accepted", NULL, NULL, NULL), NULL };
    return r;
}
static stub_reply_t f_500(const char *body) { (void)body; return stub_answer(500, "{\"error\":\"internal\"}"); }
static stub_reply_t f_503(const char *body) { (void)body; return stub_answer(503, NULL); }
static stub_reply_t f_408(const char *body) { (void)body; return stub_answer(408, NULL); }
static stub_reply_t f_500_accepted(const char *body) {
    stub_reply_t r = { STUB_ANSWER, 500, stub_proposal_reply(body, "accepted", NULL, NULL, NULL), NULL };
    return r;
}
static stub_reply_t f_errors(const char *body) {
    (void)body;
    return stub_answer(200, "{\"data\":null,\"errors\":[{\"message\":\"database temporarily unavailable\"}]}");
}
static stub_reply_t f_html(const char *body) { (void)body; return stub_answer(200, "<html>gateway</html>"); }
static stub_reply_t f_empty(const char *body) { (void)body; return stub_answer(200, NULL); }
static stub_reply_t reply_with(const char *body, const char *status, const char *reason, const char *hash) {
    stub_reply_t r = { STUB_ANSWER, 200, stub_proposal_reply(body, status, reason, NULL, hash), NULL };
    return r;
}
static stub_reply_t f_wrong_hash(const char *body) { return reply_with(body, "accepted", NULL, "0000"); }
static stub_reply_t f_no_hash(const char *body) {
    (void)body;
    return stub_answer(200, "{\"data\":{\"ProposeMolecule\":{\"status\":\"accepted\"}}}");
}
static stub_reply_t f_no_status(const char *body) { return reply_with(body, NULL, NULL, NULL); }
static stub_reply_t f_pending(const char *body) { return reply_with(body, "pending", NULL, NULL); }
static stub_reply_t f_duplicate(const char *body) { return reply_with(body, "rejected", ALREADY_EXISTS, NULL); }
static stub_reply_t f_duplicate_pruned(const char *body) {
    return reply_with(body, "rejected", "Molecule with this hash already exists (pruned)", NULL);
}
static stub_reply_t f_rejected(const char *body) { return reply_with(body, "rejected", "TIER 1: refused", NULL); }
/* A result for our molecule next to an errors list. */
static stub_reply_t with_errors(stub_reply_t reply) {
    cJSON *root = cJSON_Parse(reply.body);
    cJSON *error = cJSON_CreateObject();
    cJSON_AddStringToObject(error, "message", "a field failed");
    cJSON_AddItemToArray(cJSON_AddArrayToObject(root, "errors"), error);
    free(reply.body);
    reply.body = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return reply;
}
static stub_reply_t f_accepted_with_errors(const char *body) { return with_errors(reply_with(body, "accepted", NULL, NULL)); }
static stub_reply_t f_rejected_with_errors(const char *body) { return with_errors(f_rejected(body)); }
static stub_reply_t f_redirect(const char *body) {
    (void)body;
    stub_reply_t r = stub_answer(307, NULL);
    r.header = "Location: /graphql\r\n";
    return r;
}
#define REFUSAL(code) static stub_reply_t f_##code(const char *body) { (void)body; return stub_answer(code, "{\"error\":\"refused\"}"); }
REFUSAL(400)
REFUSAL(401)
REFUSAL(403)
REFUSAL(404)
REFUSAL(413)
REFUSAL(429)

/* ------------------------------------------------------------------ fixtures */

typedef struct {
    loopback_stub_t stub;
    ledger_t ledger;
    knishio_client_t *client;
} bench_t;

static int g_benches = 0;  /* open ones; the signatures are of the ledgers that exist now */

static knishio_client_t *client_at(const char *uri, bool session) {
    knishio_client_config_t config = { 0 };
    config.uri = uri;
    config.cell_slug = "public";
    knishio_client_t *client = NULL;
    knishio_auth_token_config_t token_config = { .token = "session", .expires_at = 4102444800LL, .pubkey = "" };
    knishio_auth_token_t *token = NULL;
    if (knishio_client_create(&client, &config) != KNISHIO_SUCCESS
        || knishio_client_set_secret(client, g_secret) != KNISHIO_SUCCESS
        || (session && (knishio_auth_token_create(&token, &token_config) != KNISHIO_SUCCESS
                        || knishio_client_set_auth_token(client, token) != KNISHIO_SUCCESS))) {
        fprintf(stdout, "cannot create a client\n");
        exit(2);
    }
    client->http_client->timeout_seconds = 20;  /* a slow sanitizer build must not look like a lost reply */
    return client;
}

static void uri_of(const bench_t *b, char uri[64]) {
    snprintf(uri, 64, "http://127.0.0.1:%u/graphql", (unsigned)b->stub.port);
}

static knishio_client_t *another_client(const bench_t *b, bool session) {
    char uri[64];
    uri_of(b, uri);
    return client_at(uri, session);
}

/* A validator whose head is the identity's USER wallet at HEAD_POSITION, and a signed-in client. */
static bench_t *bench_open(void) {
    bench_t *b = calloc(1, sizeof *b);
    if (g_benches++ == 0) {
        static unsigned int ledger = 0;
        char seed[48];
        snprintf(seed, sizeof seed, "proposal-outcome-%u", ledger++);
        knishio_free(g_secret);
        knishio_free(g_bundle);
        g_secret = g_bundle = NULL;
        knishio_generate_secret(seed, 2048, &g_secret);
        knishio_generate_bundle_hash(g_secret, NULL, NULL, &g_bundle);
        g_signed_count = 0;
    }
    knishio_wallet_t *w = NULL;
    knishio_wallet_create_simple(&w, g_secret, "USER", HEAD_POSITION);
    snprintf(b->ledger.head_position, sizeof b->ledger.head_position, "%s", HEAD_POSITION);
    snprintf(b->ledger.head_address, sizeof b->ledger.head_address, "%s", w->address);
    knishio_wallet_free(w);
    if (!stub_start(&b->stub, validate, &b->ledger)) {
        fprintf(stdout, "cannot start the stub\n");
        exit(2);
    }
    b->client = another_client(b, true);
    return b;
}

/* The signing position and hash of a proposal's body. */
static void signed_at(const stub_request_t *r, char position[80], char hash[80]) {
    position[0] = hash[0] = '\0';
    if (r) {
        stub_molecule_member(r->body, true, "position", position, 80);
        stub_molecule_member(r->body, false, "molecularHash", hash, 80);
    }
}

/* No position of any proposal received so far carries two different molecules. */
static bool one_molecule_per_position(const bench_t *b) {
    for (size_t i = 0; i < b->stub.request_count; i++) {
        if (!strstr(b->stub.requests[i].body, "ProposeMolecule")) continue;
        char position[80], hash[80];
        signed_at(&b->stub.requests[i], position, hash);
        for (size_t j = 0; j < i; j++) {
            if (!strstr(b->stub.requests[j].body, "ProposeMolecule")) continue;
            char earlier_position[80], earlier_hash[80];
            signed_at(&b->stub.requests[j], earlier_position, earlier_hash);
            if (strcasecmp(position, earlier_position) == 0 && strcmp(hash, earlier_hash) != 0) return false;
        }
    }
    return true;
}

/* Every bench ends with this rule, whatever its case was about. */
static void bench_close(bench_t *b) {
    if (!one_molecule_per_position(b)) check(false, "  two different molecules were sent for one position", NULL);
    if (!one_signature_per_position()) check(false, "  one position signed two different molecules", NULL);
    g_benches--;
    knishio_client_destroy(b->client);
    stub_stop(&b->stub);
    free(b->ledger.last_inner);
    free(b);
}

/* The next proposal fails with `fault`, after the ledger stored it when `stored`. */
static void fail_next(bench_t *b, stub_reply_t (*fault)(const char *), bool stored) {
    pthread_mutex_lock(&b->stub.lock);
    b->ledger.fault = fault;
    b->ledger.stored = stored;
    b->ledger.fault_at = b->ledger.proposals + 1;
    pthread_mutex_unlock(&b->stub.lock);
}

static knishio_error_t write_note(knishio_client_t *client, const char *id, char **hash) {
    knishio_meta_t *meta = NULL;
    knishio_meta_create(&meta, "n", id);
    *hash = NULL;
    knishio_error_t e = knishio_client_create_meta(client, "note", id, &meta, 1, hash);
    knishio_meta_free(meta);
    return e;
}

/* write_note, dropping the hash. */
static knishio_error_t note(knishio_client_t *client, const char *id) {
    char *hash = NULL;
    knishio_error_t e = write_note(client, id, &hash);
    knishio_free(hash);
    return e;
}

/* Secrets of every handle seen, to search the logs for at the end. */
static char g_secrets[160][80];
static size_t g_secret_count = 0;

static knishio_recovery_handle_t *remember(knishio_recovery_handle_t *h) {
    char *json = NULL;
    if (h && g_secret_count < 160 && knishio_recovery_handle_serialize(h, &json) == KNISHIO_SUCCESS) {
        cJSON *root = cJSON_Parse(json);
        snprintf(g_secrets[g_secret_count++], 80, "%s",
                 cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "recoverySecret")));
        cJSON_Delete(root);
    }
    knishio_free(json);
    return h;
}

static knishio_recovery_handle_t *take_handle(void) { return remember(knishio_last_unknown_outcome()); }
static knishio_recovery_handle_t *take_refused(void) { return remember(knishio_last_unexecuted_molecule()); }

/* A sign-in the caller asked for by name. */
static knishio_error_t sign_in(knishio_client_t *client) {
    knishio_request_profile_auth_token_params_t p = { .secret = g_secret };
    knishio_request_profile_auth_token_result_t *result = NULL;
    knishio_error_t e = knishio_client_request_profile_auth_token(client, &p, &result);
    knishio_request_profile_auth_token_result_free(result);
    return e;
}

static knishio_molecule_status_t resolve(knishio_client_t *client, const knishio_recovery_handle_t *h) {
    knishio_molecule_status_t status = KNISHIO_MOLECULE_STATUS_FAILED;
    return knishio_client_resolve_outcome(client, h, &status, NULL) == KNISHIO_SUCCESS
        ? status : KNISHIO_MOLECULE_STATUS_FAILED;
}

static void last_proposal_hash(bench_t *b, char out[80]) {
    const stub_request_t *r = stub_last(&b->stub, "ProposeMolecule");
    out[0] = '\0';
    if (r) stub_molecule_member(r->body, false, "molecularHash", out, 80);
}

/* The digest and the molecule of a proposal's body, printed. */
static char *proposal_part(const char *body, bool molecule) {
    cJSON *root = cJSON_Parse(body);
    const cJSON *part = molecule
        ? cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "variables"), "molecule")
        : cJSON_GetObjectItemCaseSensitive(root, "extensions");
    char *text = part ? cJSON_PrintUnformatted(part) : NULL;
    cJSON_Delete(root);
    return text;
}

/* ------------------------------------------------------------------ cases */

static void case_digest(void) {
    printf("recovery digest\n");
    char digest[KNISHIO_RECOVERY_HEX_LENGTH + 1] = "";
    check(knishio_recovery_digest("0340dad0f2eg0cb28e0ae95f218ed1c21b69c00150725da778993692cfgf70aa",
                                  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", digest)
              && same(digest, "18c0118e040558b2397ebf518dd0c7e26422e42749f9122cc01cd5dd1898edff"),
          "the shared vector", digest);
}

static void case_unknown(const char *name, stub_reply_t (*fault)(const char *), bool new_connection) {
    bench_t *b = bench_open();
    b->stub.close_each = new_connection;
    if (fault == f_stall) b->client->http_client->timeout_seconds = 1;
    fail_next(b, fault, true);
    char *hash = NULL;
    knishio_error_t e = write_note(b->client, "lost", &hash);
    knishio_recovery_handle_t *h = take_handle();
    char sent[80], uri[64], detail[256];
    last_proposal_hash(b, sent);
    uri_of(b, uri);
    const char *why = knishio_last_unknown_outcome_reason();
    const size_t posts = stub_count(&b->stub, "ProposeMolecule");
    snprintf(detail, sizeof detail, "error=%d posts=%zu why=%.90s", (int)e, posts, why ? why : "(none)");
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !hash && posts == 1 && why
              && same(knishio_recovery_handle_get_molecular_hash(h), sent)
              && same(knishio_recovery_handle_get_uri(h), uri)
              && same(knishio_recovery_handle_get_cell_slug(h), "public"),
          name, detail);
    const stub_request_t *head = stub_last(&b->stub, "QueryContinuId");
    const stub_request_t *proposal = stub_last(&b->stub, "ProposeMolecule");
    if (head && proposal && (head->connection == proposal->connection) == new_connection) {
        check(false, new_connection ? "  it went out on a new connection" : "  it went out on the reused connection", NULL);
    }
    if (resolve(b->client, h) != KNISHIO_MOLECULE_STATUS_ACCEPTED || b->ledger.count != 1
        || stub_count(&b->stub, "ProposeMolecule") != 1) {
        check(false, "  it resolves to accepted, stored once, without another proposal", NULL);
    }
    knishio_recovery_handle_free(h);
    knishio_free(hash);
    bench_close(b);
}

/* The next write and a sign-in from the pointer are both refused, naming `spent`, without a POST. */
static bool position_is_spent(bench_t *b, knishio_client_t *client, const char *spent, const char *word) {
    const size_t posts = stub_count(&b->stub, "ProposeMolecule");
    const knishio_error_t write = note(client, "another");
    knishio_recovery_handle_t *first = take_handle();
    const char *why = knishio_last_unknown_outcome_reason();
    /* The handle of a decided molecule may be gone; the reason names it in any case. */
    const bool decided = strcmp(word, "rejected") == 0 || strcmp(word, "accepted") == 0;
    const bool named = why && strstr(why, word) && strstr(why, spent)
        && (first ? same(knishio_recovery_handle_get_molecular_hash(first), spent) : decided);
    const knishio_error_t login = sign_in(client);
    knishio_recovery_handle_t *second = take_handle();
    const bool ok = write == KNISHIO_ERROR_OUTCOME_UNKNOWN && login == KNISHIO_ERROR_OUTCOME_UNKNOWN && named
        && (second ? same(knishio_recovery_handle_get_molecular_hash(second), spent) : decided) && stub_count(&b->stub, "ProposeMolecule") == posts;
    knishio_recovery_handle_free(first);
    knishio_recovery_handle_free(second);
    return ok;
}

/* The next write is accepted, signed at the head the validator reports before it. */
static bool writes_at_new_head(bench_t *b, knishio_client_t *client, const char *spent_position) {
    char head[80], position[80], hash[80];
    snprintf(head, sizeof head, "%s", b->ledger.head_position);
    const knishio_error_t e = note(client, "at-new-head");
    signed_at(stub_last(&b->stub, "ProposeMolecule"), position, hash);
    return e == KNISHIO_SUCCESS && same(position, head) && strcasecmp(position, spent_position) != 0;
}

/* HTTP refusals before execution: an ordinary error, but the signature has left. */
static void case_refused(const char *name, stub_reply_t (*fault)(const char *), knishio_error_t expected) {
    bench_t *b = bench_open();
    knishio_recovery_handle_t *before = knishio_last_unknown_outcome();
    fail_next(b, fault, false);
    char *hash = NULL, position[80], sent[80], detail[160];
    const knishio_error_t e = write_note(b->client, "refused", &hash);
    knishio_recovery_handle_t *after = knishio_last_unknown_outcome();
    knishio_recovery_handle_t *refused = take_refused();
    signed_at(stub_last(&b->stub, "ProposeMolecule"), position, sent);
    const size_t posts = stub_count(&b->stub, "ProposeMolecule");
    snprintf(detail, sizeof detail, "error=%d posts=%zu handle=%s", (int)e, posts, refused ? "yes" : "no");
    check(e == expected && !hash && posts == 1 && before == after
              && same(knishio_recovery_handle_get_molecular_hash(refused), sent), name, detail);
    check(position_is_spent(b, b->client, sent, "refused"), "  no other write and no sign-in is signed there", NULL);

    knishio_graphql_response_t *response = NULL;
    const knishio_error_t again = refused ? knishio_client_resubmit(b->client, refused, &response) : KNISHIO_ERROR_INVALID_ARGS;
    char again_position[80], again_hash[80];
    signed_at(stub_last(&b->stub, "ProposeMolecule"), again_position, again_hash);
    check(again == KNISHIO_SUCCESS && response && response->success && same(again_hash, sent)
              && writes_at_new_head(b, b->client, position),
          "  the identical molecule is accepted, and the next write signs at the new head", NULL);
    knishio_graphql_response_free(response);
    knishio_recovery_handle_free(before);
    knishio_recovery_handle_free(after);
    knishio_recovery_handle_free(refused);
    bench_close(b);
}

static void case_rejected(const char *name, stub_reply_t (*fault)(const char *), bool moves) {
    bench_t *b = bench_open();
    knishio_recovery_handle_t *before = knishio_last_unknown_outcome();
    b->ledger.stored_status = "rejected";
    b->ledger.rejection_moves_head = moves;
    fail_next(b, fault, true);
    char *hash = NULL, position[80], sent[80], detail[96];
    const knishio_error_t e = write_note(b->client, "rejected", &hash);
    knishio_recovery_handle_t *after = knishio_last_unknown_outcome();
    knishio_recovery_handle_t *rejected = take_refused();
    signed_at(stub_last(&b->stub, "ProposeMolecule"), position, sent);
    snprintf(detail, sizeof detail, "error=%d handle=%s", (int)e, rejected ? "yes" : "no");
    check(e == KNISHIO_ERROR_INVALID_RESPONSE && !hash && before == after
              && same(knishio_recovery_handle_get_molecular_hash(rejected), sent), name, detail);
    knishio_recovery_handle_free(rejected);
    if (moves) check(writes_at_new_head(b, b->client, position), "  the head moved: the next write signs there", NULL);
    else check(position_is_spent(b, b->client, sent, "rejected"), "  the head did not move: nothing else is signed there", NULL);
    knishio_recovery_handle_free(before);
    knishio_recovery_handle_free(after);
    bench_close(b);
}

static void case_outcome_table(void) {
    printf("stored by the validator, reply lost: one POST, unknown with the hash, resolves to accepted\n");
    case_unknown("dropped connection, reused", f_drop, false);
    case_unknown("dropped connection, new", f_drop, true);
    case_unknown("timeout", f_stall, false);
    case_unknown("reply cut short", f_truncate, false);
    case_unknown("HTTP 500", f_500, false);
    case_unknown("HTTP 500 with an accepted body", f_500_accepted, false);
    case_unknown("HTTP 503", f_503, false);
    case_unknown("HTTP 408", f_408, false);
    case_unknown("redirect", f_redirect, false);
    case_unknown("GraphQL errors without a result", f_errors, false);
    case_unknown("a gateway page", f_html, false);
    case_unknown("an empty reply", f_empty, false);
    case_unknown("another molecule's hash", f_wrong_hash, false);
    case_unknown("no hash", f_no_hash, false);
    case_unknown("no status", f_no_status, false);
    case_unknown("status pending", f_pending, false);
    case_unknown("already exists", f_duplicate, false);
    case_unknown("already exists (pruned)", f_duplicate_pruned, false);

    printf("refused with an HTTP status: an ordinary error with the handle, and the position is spent\n");
    case_refused("HTTP 400", f_400, KNISHIO_ERROR_HTTP_REQUEST);
    case_refused("HTTP 401", f_401, KNISHIO_ERROR_UNAUTHENTICATED);
    case_refused("HTTP 403", f_403, KNISHIO_ERROR_UNAUTHENTICATED);
    case_refused("HTTP 404", f_404, KNISHIO_ERROR_HTTP_REQUEST);
    case_refused("HTTP 413", f_413, KNISHIO_ERROR_HTTP_REQUEST);
    case_refused("HTTP 429", f_429, KNISHIO_ERROR_HTTP_REQUEST);

    printf("rejected by the ledger: an ordinary failure, and only a moved head is signed\n");
    case_rejected("rejected", f_rejected, true);
    case_rejected("rejected, head unchanged", f_rejected, false);
    case_rejected("rejected, with errors", f_rejected_with_errors, true);

    /* An operation with a result object returns the error, not a failed result. */
    bench_t *b = bench_open();
    knishio_transfer_params_t transfer = { .recipient = OTHER_BUNDLE, .token = "TOK", .amount = 1, .batch_id = "b" };
    knishio_transfer_result_t *refused = NULL;
    fail_next(b, f_429, false);
    check(knishio_client_transfer_tokens(b->client, &transfer, &refused) == KNISHIO_ERROR_HTTP_REQUEST && !refused,
          "a transfer refused with HTTP 429 returns an error and no result", NULL);
    knishio_transfer_result_free(refused);
    refused = NULL;
    bench_close(b);
    b = bench_open();
    fail_next(b, f_accepted_with_errors, true);
    check(knishio_client_transfer_tokens(b->client, &transfer, &refused) == KNISHIO_SUCCESS && refused && refused->success,
          "an accepted result decides although the reply has errors", NULL);
    knishio_transfer_result_free(refused);
    bench_close(b);

    b = bench_open();
    char *hash = NULL;
    knishio_error_t e = write_note(b->client, "ok", &hash);
    char sent[80];
    last_proposal_hash(b, sent);
    check(e == KNISHIO_SUCCESS && same(hash, sent) && note(b->client, "ok-2") == KNISHIO_SUCCESS,
          "control: two accepted writes", NULL);
    knishio_free(hash);
    bench_close(b);
}

static void case_position_guard(void) {
    printf("position guard\n");
    bench_t *b = bench_open();
    fail_next(b, f_drop, false);
    note(b->client, "first");
    knishio_recovery_handle_t *lost = take_handle();
    knishio_error_t e = note(b->client, "second");
    knishio_recovery_handle_t *again = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && again == lost && stub_count(&b->stub, "ProposeMolecule") == 1,
          "a different write at the unresolved position is refused, naming the first molecule",
          knishio_last_unknown_outcome_reason());

    knishio_request_profile_auth_token_params_t login = { .secret = g_secret };
    knishio_request_profile_auth_token_result_t *login_result = NULL;
    e = knishio_client_request_profile_auth_token(b->client, &login, &login_result);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !login_result && stub_count(&b->stub, "ProposeMolecule") == 1,
          "so is a sign-in from that position", NULL);

    knishio_transfer_params_t transfer = { .recipient = OTHER_BUNDLE, .token = "TOK", .amount = 1, .batch_id = "b" };
    knishio_transfer_result_t *sent = NULL;
    e = knishio_client_transfer_tokens(b->client, &transfer, &sent);
    check(e == KNISHIO_SUCCESS && sent && sent->success, "a transfer signed at another position goes out", NULL);
    knishio_transfer_result_free(sent);

    check(resolve(b->client, lost) == KNISHIO_MOLECULE_STATUS_UNKNOWN && note(b->client, "third") == KNISHIO_ERROR_OUTCOME_UNKNOWN,
          "a validator that does not know the molecule does not free the position", NULL);

    knishio_graphql_response_t *response = NULL;
    e = knishio_client_resubmit(b->client, lost, &response);
    check(e == KNISHIO_SUCCESS && response && response->success && note(b->client, "fourth") == KNISHIO_SUCCESS,
          "after the identical molecule is accepted, the next write goes out", NULL);
    knishio_graphql_response_free(response);
    knishio_recovery_handle_free(lost);
    knishio_recovery_handle_free(again);
    bench_close(b);

    b = bench_open();
    b->ledger.stored_status = "rejected";
    fail_next(b, f_drop, true);
    note(b->client, "first");
    lost = take_handle();
    knishio_molecule_status_t status = KNISHIO_MOLECULE_STATUS_UNKNOWN;
    char *reason = NULL;
    e = knishio_client_resolve_outcome(b->client, lost, &status, &reason);
    check(e == KNISHIO_SUCCESS && status == KNISHIO_MOLECULE_STATUS_REJECTED && reason
              && strstr(reason, "ContinuID chain validation failed"),
          "a resolved rejection gives its reason", reason);
    check(position_is_spent(b, b->client, knishio_recovery_handle_get_molecular_hash(lost), "rejected"),
          "and does not free the position while the head is there", NULL);
    knishio_free(reason);
    knishio_recovery_handle_free(lost);
    bench_close(b);

    b = bench_open();
    fail_next(b, f_drop, true);
    note(b->client, "first");
    check(note(b->client, "second") == KNISHIO_SUCCESS,
          "when the head moved on, the next write signs at the new position without a resolve", NULL);
    bench_close(b);

    /* The same after an acceptance, for example when a replica answers the head read late. */
    b = bench_open();
    b->ledger.head_lags = true;
    check(note(b->client, "first") == KNISHIO_SUCCESS && note(b->client, "second") == KNISHIO_ERROR_OUTCOME_UNKNOWN
              && stub_count(&b->stub, "ProposeMolecule") == 1,
          "an accepted molecule's position is not signed again when the head read lags", NULL);
    bench_close(b);

    /* A handle restored in a new process blocks the position there too. */
    b = bench_open();
    b->ledger.stored_status = "pending";
    b->ledger.stays_pending = true;
    fail_next(b, f_drop, true);
    note(b->client, "first");
    lost = take_handle();
    knishio_client_t *restarted = another_client(b, true);
    check(resolve(restarted, lost) == KNISHIO_MOLECULE_STATUS_PENDING
              && note(restarted, "second") == KNISHIO_ERROR_OUTCOME_UNKNOWN && stub_count(&b->stub, "ProposeMolecule") == 1,
          "a pending molecule resolved on another client blocks its position there", NULL);
    b->ledger.stays_pending = false;
    check(resolve(restarted, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED, "then the recovery finishes it", NULL);
    knishio_client_destroy(restarted);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

static void case_resubmit(void) {
    printf("resubmit\n");
    bench_t *b = bench_open();
    fail_next(b, f_drop, false);
    note(b->client, "first");
    knishio_recovery_handle_t *lost = take_handle();
    char *stored = NULL;
    knishio_recovery_handle_t *restored = NULL;
    knishio_error_t e = knishio_recovery_handle_serialize(lost, &stored);
    check(e == KNISHIO_SUCCESS && knishio_recovery_handle_deserialize(stored, &restored) == KNISHIO_SUCCESS
              && same(knishio_recovery_handle_get_molecular_hash(restored), knishio_recovery_handle_get_molecular_hash(lost))
              && same(knishio_recovery_handle_get_uri(restored), knishio_recovery_handle_get_uri(lost)),
          "a handle survives serialization", NULL);

    knishio_client_t *guest = NULL;
    knishio_graphql_response_t *response = NULL;
    char *first_molecule = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, true);
    char *first_receipt = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, false);
    fail_next(b, f_drop, true);
    e = knishio_client_resubmit(b->client, restored, &response);
    char *second_molecule = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, true);
    char *second_receipt = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, false);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !response && stub_count(&b->stub, "ProposeMolecule") == 2,
          "a resubmission whose reply is lost is unknown again, sent once", NULL);
    check(first_receipt && same(first_molecule, second_molecule) && same(first_receipt, second_receipt),
          "it carries the identical molecule and receipt", first_receipt);
    e = knishio_client_resubmit(b->client, restored, &response);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && b->ledger.count == 1,
          "a stored molecule sent again (already exists) stays unknown, stored once", NULL);
    check(resolve(b->client, restored) == KNISHIO_MOLECULE_STATUS_ACCEPTED && note(b->client, "next") == KNISHIO_SUCCESS,
          "and resolves to accepted", NULL);

    knishio_client_t *elsewhere = client_at("http://127.0.0.1:9/graphql", true);
    knishio_molecule_status_t status = KNISHIO_MOLECULE_STATUS_UNKNOWN;
    check(knishio_client_resubmit(elsewhere, restored, &response) == KNISHIO_ERROR_INVALID_ARGS
              && knishio_client_resolve_outcome(elsewhere, restored, &status, NULL) == KNISHIO_ERROR_INVALID_ARGS,
          "a client of another endpoint is refused", NULL);
    knishio_client_destroy(elsewhere);

    static const char *const broken[] = {
        "", "{}", "null", "[]", "{\"molecularHash\":\"x\"}",
        "{\"molecularHash\":\"x\",\"recoverySecret\":\"00\",\"uri\":\"http://127.0.0.1/\",\"cellSlug\":null,"
        "\"molecule\":{\"molecularHash\":\"x\",\"atoms\":[{\"index\":0}]}}"
    };
    bool refused = true;
    for (size_t i = 0; i < sizeof broken / sizeof broken[0]; i++) {
        knishio_recovery_handle_t *h = NULL;
        refused = refused && knishio_recovery_handle_deserialize(broken[i], &h) == KNISHIO_ERROR_INVALID_JSON && !h;
    }
    cJSON *swapped = cJSON_Parse(stored);
    cJSON_ReplaceItemInObjectCaseSensitive(swapped, "molecularHash", cJSON_CreateString("another"));
    char *text = cJSON_PrintUnformatted(swapped);
    knishio_recovery_handle_t *h = NULL;
    refused = refused && knishio_recovery_handle_deserialize(text, &h) == KNISHIO_ERROR_INVALID_JSON && !h;
    check(refused, "text that is not a complete handle, or names another molecule, is refused", NULL);
    cJSON_free(text);

    /* A handle with another secret learns nothing. */
    cJSON_ReplaceItemInObjectCaseSensitive(swapped, "molecularHash",
                                           cJSON_CreateString(knishio_recovery_handle_get_molecular_hash(lost)));
    cJSON_ReplaceItemInObjectCaseSensitive(swapped, "recoverySecret",
        cJSON_CreateString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    text = cJSON_PrintUnformatted(swapped);
    e = knishio_recovery_handle_deserialize(text, &h);
    guest = another_client(b, false);
    check(e == KNISHIO_SUCCESS && resolve(guest, h) == KNISHIO_MOLECULE_STATUS_UNKNOWN,
          "a wrong secret resolves to unknown, not rejected", NULL);
    knishio_client_destroy(guest);
    knishio_recovery_handle_free(h);
    cJSON_free(text);
    cJSON_Delete(swapped);

    cJSON_free(first_molecule);
    cJSON_free(first_receipt);
    cJSON_free(second_molecule);
    cJSON_free(second_receipt);
    knishio_free(stored);
    knishio_recovery_handle_free(restored);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

/* The n-th proposal (1-based) the validator received. */
static const stub_request_t *proposal_at(bench_t *b, size_t n) {
    for (size_t i = 0; i < b->stub.request_count; i++) {
        if (strstr(b->stub.requests[i].body, "ProposeMolecule") && --n == 0) return &b->stub.requests[i];
    }
    return NULL;
}

/* A write that never reached the ledger, its session gone. */
static knishio_recovery_handle_t *lost_write(bench_t *b) {
    fail_next(b, f_drop, false);
    note(b->client, "first");
    return take_handle();
}

static void case_session_exit(void) {
    printf("resubmitting without a live session\n");
    for (int expired = 0; expired < 2; expired++) {
        bench_t *b = bench_open();
        knishio_recovery_handle_t *lost = lost_write(b);
        knishio_client_t *client = another_client(b, false);
        if (expired) {
            knishio_auth_token_config_t old = { .token = "old", .expires_at = 1000, .pubkey = "" };
            knishio_auth_token_t *token = NULL;
            knishio_auth_token_create(&token, &old);
            knishio_client_set_auth_token(client, token);
        }
        knishio_graphql_response_t *response = NULL;
        knishio_error_t e = knishio_client_resubmit(client, lost, &response);
        char token[32] = "", position[80] = "", detail[96];
        const stub_request_t *sign_in = proposal_at(b, 2);
        const stub_request_t *again = proposal_at(b, 3);
        if (sign_in) stub_molecule_member(sign_in->body, true, "token", token, sizeof token);
        if (sign_in) stub_molecule_member(sign_in->body, true, "position", position, sizeof position);
        char *first = proposal_part(proposal_at(b, 1)->body, true);
        char *second = again ? proposal_part(again->body, true) : NULL;
        snprintf(detail, sizeof detail, "error=%d proposals=%zu signer=%s", (int)e, stub_count(&b->stub, "ProposeMolecule"), token);
        check(e == KNISHIO_SUCCESS && response && response->success && stub_count(&b->stub, "ProposeMolecule") == 3
                  && same(token, "AUTH") && strcmp(position, HEAD_POSITION) != 0 && again->has_auth && same(first, second)
                  && stub_count(&b->stub, "QueryContinuId") == 1,
              expired ? "an expired session: signs in from a fresh AUTH wallet, then sends the identical molecule"
                      : "no session: signs in from a fresh AUTH wallet, then sends the identical molecule", detail);
        check(!knishio_client_get_auth_token(client), "that session is dropped afterwards", NULL);
        check(knishio_client_authenticate(client, g_secret, false) == KNISHIO_SUCCESS && note(client, "next") == KNISHIO_SUCCESS,
              "a normal sign-in and the next write follow", NULL);
        cJSON_free(first);
        cJSON_free(second);
        knishio_graphql_response_free(response);
        knishio_client_destroy(client);
        knishio_recovery_handle_free(lost);
        bench_close(b);
    }

    bench_t *b = bench_open();
    knishio_recovery_handle_t *lost = lost_write(b);
    knishio_client_t *client = another_client(b, false);
    knishio_graphql_response_t *response = NULL;
    fail_next(b, f_429, false);
    knishio_error_t e = knishio_client_resubmit(client, lost, &response);
    check(e == KNISHIO_ERROR_HTTP_REQUEST && !response && stub_count(&b->stub, "ProposeMolecule") == 2,
          "a refused sign-in is returned and nothing is submitted", NULL);

    /* The sign-in itself is lost: it is the unresolved one now. */
    fail_next(b, f_drop, true);
    e = knishio_client_resubmit(client, lost, &response);
    knishio_recovery_handle_t *sign_in = take_handle();
    char sent[80];
    last_proposal_hash(b, sent);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !response && stub_count(&b->stub, "ProposeMolecule") == 3
              && same(knishio_recovery_handle_get_molecular_hash(sign_in), sent) && sign_in != lost,
          "a lost sign-in is unknown under its own hash, and nothing is submitted", NULL);
    e = knishio_client_resubmit(client, lost, &response);
    knishio_recovery_handle_t *named = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && named == sign_in && stub_count(&b->stub, "ProposeMolecule") == 3,
          "no second implicit sign-in competes with it", NULL);
    check(resolve(client, sign_in) == KNISHIO_MOLECULE_STATUS_ACCEPTED
              && knishio_client_resubmit(client, lost, &response) == KNISHIO_SUCCESS && response && response->success,
          "once it is resolved, the resubmission goes through", NULL);
    knishio_graphql_response_free(response);
    response = NULL;
    knishio_recovery_handle_free(named);
    knishio_recovery_handle_free(sign_in);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(lost);
    bench_close(b);

    /* Whose sign-in? Only the molecule's own identity. */
    b = bench_open();
    lost = lost_write(b);
    char *other = NULL;
    knishio_generate_secret("proposal-outcome-other", 2048, &other);
    client = another_client(b, false);
    knishio_client_set_secret(client, other);
    char uri[64];
    uri_of(b, uri);
    knishio_client_config_t config = { .uri = uri, .cell_slug = "public" };
    knishio_client_t *keyless = NULL;
    knishio_client_create(&keyless, &config);
    check(knishio_client_resubmit(client, lost, &response) == KNISHIO_ERROR_AUTH
              && knishio_client_resubmit(keyless, lost, &response) == KNISHIO_ERROR_AUTH
              && stub_count(&b->stub, "ProposeMolecule") == 1,
          "a client of another identity, or without a secret, sends nothing", NULL);
    knishio_client_destroy(client);
    knishio_client_destroy(keyless);
    knishio_free(other);

    /* A restored handle whose resubmission is refused blocks its position on this client too. */
    client = another_client(b, true);
    fail_next(b, f_429, false);
    e = knishio_client_resubmit(client, lost, &response);
    check(e == KNISHIO_ERROR_HTTP_REQUEST && note(client, "second") == KNISHIO_ERROR_OUTCOME_UNKNOWN
              && stub_count(&b->stub, "ProposeMolecule") == 2,
          "after a refused resubmission the position stays blocked", NULL);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

static void case_redirects(void) {
    printf("redirects\n");
    bench_t *b = bench_open();
    bench_t *elsewhere = bench_open();
    fail_next(b, f_drop, true);
    note(b->client, "first");
    knishio_recovery_handle_t *lost = take_handle();
    char uri[64];
    uri_of(elsewhere, uri);
    snprintf(b->ledger.redirect, sizeof b->ledger.redirect, "Location: %s\r\n", uri);
    knishio_client_t *client = another_client(b, true);
    char *out = NULL;
    const knishio_error_t write = note(client, "second");
    const knishio_error_t login = knishio_client_authenticate(client, g_secret, false);
    const knishio_error_t query = knishio_client_execute_query(client, "query Q { __typename }", NULL, &out);
    check(write == KNISHIO_ERROR_INVALID_RESPONSE && login == KNISHIO_ERROR_INVALID_RESPONSE
              && query == KNISHIO_ERROR_INVALID_RESPONSE && !out && resolve(client, lost) == KNISHIO_MOLECULE_STATUS_UNKNOWN,
          "a redirected read is a failure, and a redirected recovery is unknown", NULL);
    check(elsewhere->stub.request_count == 0, "nothing reaches the other host", NULL);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(lost);
    bench_close(elsewhere);
    bench_close(b);
}

static void case_resolve_sources(void) {
    printf("resolve\n");
    bench_t *b = bench_open();
    b->ledger.old = true;
    fail_next(b, f_drop, true);
    note(b->client, "first");
    knishio_recovery_handle_t *lost = take_handle();
    knishio_client_t *guest = another_client(b, false);
    check(resolve(guest, lost) == KNISHIO_MOLECULE_STATUS_UNKNOWN && b->ledger.recoveries == 1 && b->ledger.status_reads == 0,
          "an older validator, no session: unknown, no status query", NULL);
    check(resolve(b->client, lost) == KNISHIO_MOLECULE_STATUS_UNKNOWN && b->ledger.recoveries == 2 && b->ledger.status_reads == 1,
          "an older validator, a session: both asked, unknown", NULL);
    check(stub_count(&b->stub, "ProposeMolecule") == 1, "neither submitted anything", NULL);

    b->ledger.old = false;
    check(resolve(guest, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED && b->ledger.status_reads == 1,
          "the recovery secret alone resolves it, without a session", NULL);
    knishio_client_destroy(guest);

    /* No receipt at the validator (one that ignored the extension): the session's status query. */
    b->ledger.entries[0].digest[0] = '\0';
    check(resolve(b->client, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED && b->ledger.status_reads == 2,
          "without a receipt, the session's status query resolves it", NULL);
    knishio_recovery_handle_free(lost);
    bench_close(b);

    check(knishio_http_url_is_protected("https://node.example/graphql")
              && knishio_http_url_is_protected("http://localhost:8080/graphql")
              && knishio_http_url_is_protected("http://127.0.0.1:1/graphql")
              && knishio_http_url_is_protected("http://[::1]:8080/graphql")
              && !knishio_http_url_is_protected("http://node.example/graphql")
              && !knishio_http_url_is_protected("http://localhost@node.example/graphql")
              && !knishio_http_url_is_protected("http://localhost.node.example/graphql")
              && !knishio_http_url_is_protected("http://127.0.0.1.node.example/graphql")
              && !knishio_http_url_is_protected("http://10.0.0.1/https://localhost")
              && !knishio_http_url_is_protected(NULL),
          "protected endpoints are https and loopback hosts only", NULL);

    /* 192.0.2.1 is a documentation address: a request to it could only time out (1 s). */
    knishio_client_t *plain = client_at("http://192.0.2.1/graphql", false);
    char *stored = strdup("{\"molecularHash\":\"x\",\"recoverySecret\":\"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\","
                          "\"uri\":\"http://192.0.2.1/graphql\",\"cellSlug\":null,"
                          "\"molecule\":{\"molecularHash\":\"x\",\"atoms\":[{\"index\":0,\"position\":\"aa\"}]}}");
    knishio_recovery_handle_t *h = NULL;
    knishio_recovery_handle_deserialize(stored, &h);
    knishio_molecule_status_t status = KNISHIO_MOLECULE_STATUS_FAILED;
    char *reason = NULL;
    knishio_error_t e = knishio_client_resolve_outcome(plain, h, &status, &reason);
    check(e == KNISHIO_SUCCESS && status == KNISHIO_MOLECULE_STATUS_UNKNOWN && reason && strstr(reason, "https"),
          "over plain http to another host the secret is not sent", reason);
    knishio_free(reason);
    free(stored);
    knishio_recovery_handle_free(h);
    knishio_client_destroy(plain);
}

static void case_lost_login(void) {
    printf("lost sign-ins\n");
    bench_t *b = bench_open();
    b->ledger.head_position[0] = '\0';
    char uri[64];
    uri_of(b, uri);
    fail_next(b, f_drop, true);
    knishio_client_t *client = NULL;
    knishio_error_t e = knishio_client_init_authenticated(&client, uri, g_secret, "public");
    knishio_recovery_handle_t *lost = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !client && lost && stub_count(&b->stub, "ProposeMolecule") == 1,
          "a lost first sign-in is unknown after one POST, and its handle outlives the client", NULL);
    client = another_client(b, false);
    check(resolve(client, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED && !knishio_client_get_auth_token(client),
          "a client without a session resolves it and is not signed in by that", NULL);
    e = knishio_client_authenticate(client, g_secret, false);
    char token[32] = "";
    stub_molecule_member(stub_last(&b->stub, "ProposeMolecule")->body, true, "token", token, sizeof token);
    check(e == KNISHIO_SUCCESS && same(token, "USER") && note(client, "next") == KNISHIO_SUCCESS,
          "a normal sign-in from the new head follows, and the next write works", token);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(lost);
    bench_close(b);

    static const struct { const char *name; stub_reply_t (*fault)(const char *); knishio_error_t error; size_t posts; } cases[] = {
        { "dropped connection", f_drop, KNISHIO_ERROR_OUTCOME_UNKNOWN, 1 },
        { "HTTP 503", f_503, KNISHIO_ERROR_OUTCOME_UNKNOWN, 1 },
        { "GraphQL errors", f_errors, KNISHIO_ERROR_OUTCOME_UNKNOWN, 1 },
        { "already exists", f_duplicate, KNISHIO_ERROR_OUTCOME_UNKNOWN, 1 },
        { "HTTP 429", f_429, KNISHIO_ERROR_HTTP_REQUEST, 1 },
        { "accepted, with errors", f_accepted_with_errors, KNISHIO_ERROR_AUTHORIZATION_REJECTED, 1 },
        { "a definitive rejection (control: one AUTH fallback)", f_rejected, KNISHIO_SUCCESS, 2 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        b = bench_open();
        fail_next(b, cases[i].fault, false);
        e = knishio_client_authenticate(b->client, g_secret, false);
        char name[128], detail[64];
        const size_t posts = stub_count(&b->stub, "ProposeMolecule");
        snprintf(name, sizeof name, "pointer-signed sign-in, %s", cases[i].name);
        snprintf(detail, sizeof detail, "error=%d posts=%zu", (int)e, posts);
        check(e == cases[i].error && posts == cases[i].posts, name, detail);
        bench_close(b);
    }
}

static void case_refused_login(void) {
    printf("refused sign-ins\n");
    bench_t *b = bench_open();
    fail_next(b, f_429, false);
    char position[80], sent[80];
    knishio_error_t e = knishio_client_authenticate(b->client, g_secret, false);
    knishio_recovery_handle_t *refused = take_refused();
    signed_at(stub_last(&b->stub, "ProposeMolecule"), position, sent);
    check(e == KNISHIO_ERROR_HTTP_REQUEST && same(position, HEAD_POSITION)
              && same(knishio_recovery_handle_get_molecular_hash(refused), sent)
              && position_is_spent(b, b->client, sent, "refused"),
          "signed at the pointer: neither a sign-in nor a write is signed there again", NULL);
    knishio_graphql_response_t *response = NULL;
    e = refused ? knishio_client_resubmit(b->client, refused, &response) : KNISHIO_ERROR_INVALID_ARGS;
    check(e == KNISHIO_SUCCESS && response && response->success && sign_in(b->client) == KNISHIO_SUCCESS
              && note(b->client, "next") == KNISHIO_SUCCESS,
          "the identical sign-in is accepted, then a normal one and a write", NULL);
    knishio_graphql_response_free(response);
    response = NULL;
    knishio_recovery_handle_free(refused);
    bench_close(b);

    /* Rejected at the pointer, and the one fallback refused: the pointer stays spent. */
    b = bench_open();
    b->ledger.stored_status = "rejected";
    fail_next(b, f_rejected, true);
    e = sign_in(b->client);
    check(e == KNISHIO_SUCCESS && stub_count(&b->stub, "ProposeMolecule") == 2, "a rejected one still falls back once", NULL);
    snprintf(b->ledger.head_position, sizeof b->ledger.head_position, "%s", HEAD_POSITION);
    knishio_wallet_t *w = NULL;
    knishio_wallet_create_simple(&w, g_secret, "USER", HEAD_POSITION);
    snprintf(b->ledger.head_address, sizeof b->ledger.head_address, "%s", w->address);
    knishio_wallet_free(w);
    signed_at(proposal_at(b, 1), position, sent);
    check(position_is_spent(b, b->client, sent, "rejected"), "and leaves the pointer spent", NULL);
    bench_close(b);

    /* A first sign-in uses a random position, so a refused one is in nobody's way. */
    b = bench_open();
    b->ledger.head_position[0] = '\0';
    knishio_client_t *client = another_client(b, false);
    fail_next(b, f_429, false);
    e = knishio_client_authenticate(client, g_secret, false);
    const knishio_error_t second = knishio_client_authenticate(client, g_secret, false);
    char other_position[80], other[80];
    signed_at(proposal_at(b, 1), position, sent);
    signed_at(proposal_at(b, 2), other_position, other);
    check(e == KNISHIO_ERROR_HTTP_REQUEST && second == KNISHIO_SUCCESS && other_position[0]
              && strcmp(position, other_position) != 0 && note(client, "next") == KNISHIO_SUCCESS,
          "a refused first sign-in is followed by one at another position", NULL);
    knishio_client_destroy(client);
    bench_close(b);

    /* Nor in the way of the sign-in a resubmission makes by itself. */
    b = bench_open();
    knishio_recovery_handle_t *lost = lost_write(b);
    client = another_client(b, false);
    fail_next(b, f_429, false);
    e = knishio_client_resubmit(client, lost, &response);
    check(position_is_spent(b, client, knishio_recovery_handle_get_molecular_hash(lost), "unresolved"),
          "a handle whose resubmission sent only a sign-in still marks its position spent", NULL);
    const knishio_error_t retried = knishio_client_resubmit(client, lost, &response);
    check(e == KNISHIO_ERROR_HTTP_REQUEST && retried == KNISHIO_SUCCESS && response && response->success,
          "a resubmission whose own sign-in was refused can be repeated", NULL);
    knishio_graphql_response_free(response);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

static knishio_molecule_t *prebuilt(knishio_client_t *client, const char *id, knishio_wallet_t **source,
                                    knishio_wallet_t **remainder);

/* The body of the last proposal carries exactly the molecule in `h`. */
static bool sent_as_signed(bench_t *b, const knishio_recovery_handle_t *h) {
    char *text = NULL;
    if (!h || knishio_recovery_handle_serialize(h, &text) != KNISHIO_SUCCESS) return false;
    cJSON *root = cJSON_Parse(text);
    char *kept = cJSON_PrintUnformatted(cJSON_GetObjectItemCaseSensitive(root, "molecule"));
    char *sent = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, true);
    const bool ok = same(kept, sent);
    cJSON_free(kept);
    cJSON_free(sent);
    cJSON_Delete(root);
    knishio_free(text);
    return ok;
}

static bool resubmits(knishio_client_t *client, const knishio_recovery_handle_t *h) {
    knishio_graphql_response_t *response = NULL;
    const bool ok = h && knishio_client_resubmit(client, h, &response) == KNISHIO_SUCCESS && response && response->success;
    knishio_graphql_response_free(response);
    return ok;
}

static void case_signed_not_sent(void) {
    printf("signed, but not sent\n");
    char detail[96];
    bench_t *b = bench_open();
    b->stub.close_each = true;
    g_unplug = &b->stub;
    knishio_error_t e = note(b->client, "first");
    knishio_recovery_handle_t *kept = take_refused();
    snprintf(detail, sizeof detail, "error=%d signatures=%zu handle=%s", (int)e, g_signed_count, kept ? "yes" : "no");
    check(e == KNISHIO_ERROR_NETWORK && g_signed_count == 1
              && same(knishio_recovery_handle_get_molecular_hash(kept), g_signed[0].hash),
          "refused connection: an ordinary network error with the handle", detail);
    check(note(b->client, "down") == KNISHIO_ERROR_NETWORK && g_signed_count == 1,
          "while the validator is away nothing more is signed", NULL);
    knishio_transfer_params_t transfer = { .recipient = OTHER_BUNDLE, .token = "TOK", .amount = 1, .batch_id = "b" };
    knishio_transfer_result_t *moved = NULL;
    e = knishio_client_transfer_tokens(b->client, &transfer, &moved);
    knishio_recovery_handle_t *none = knishio_last_unexecuted_molecule();
    check(e != KNISHIO_SUCCESS && !moved && g_signed_count == 1 && !none, "and an operation that signed nothing gives no handle", NULL);
    knishio_recovery_handle_free(none);
    stub_listen(&b->stub);
    check(position_is_spent(b, b->client, g_signed[0].hash, "not sent") && g_signed_count == 1,
          "back again: no other write and no sign-in is signed there", NULL);
    check(resubmits(b->client, kept) && sent_as_signed(b, kept) && writes_at_new_head(b, b->client, g_signed[0].position),
          "the identical molecule is accepted, and the next write signs at the new head", NULL);
    knishio_recovery_handle_free(kept);
    bench_close(b);

    /* The transport has no keys, so the signed molecule cannot be encrypted. */
    b = bench_open();
    knishio_client_set_encryption(b->client, true);
    e = note(b->client, "first");
    kept = take_refused();
    snprintf(detail, sizeof detail, "error=%d signatures=%zu", (int)e, g_signed_count);
    check(e == KNISHIO_ERROR_INVALID_STATE && g_signed_count == 1 && stub_count(&b->stub, "ProposeMolecule") == 0
              && same(knishio_recovery_handle_get_molecular_hash(kept), g_signed[0].hash)
              && position_is_spent(b, b->client, g_signed[0].hash, "not sent"),
          "a failed encryption leaves the position spent", detail);
    knishio_client_set_encryption(b->client, false);
    check(resubmits(b->client, kept) && writes_at_new_head(b, b->client, g_signed[0].position), "and is left the same way", NULL);
    knishio_recovery_handle_free(kept);
    bench_close(b);

    /* The SDK's own check fails on a signed molecule. */
    b = bench_open();
    knishio_wallet_t *s1 = NULL, *r1 = NULL;
    knishio_molecule_t *broken = prebuilt(b->client, "broken", &s1, &r1);
    knishio_free(broken->atoms[0]->meta_id);
    broken->atoms[0]->meta_id = strdup("changed");
    knishio_graphql_response_t *response = NULL;
    e = knishio_client_submit_molecule(b->client, broken, "ProposeMolecule", "mutation ProposeMolecule { __typename }", &response);
    snprintf(detail, sizeof detail, "error=%d", (int)e);
    check(e != KNISHIO_SUCCESS && e != KNISHIO_ERROR_OUTCOME_UNKNOWN && !response
              && position_is_spent(b, b->client, broken->molecular_hash, "not sent"),
          "a molecule that fails the local check leaves its position spent", detail);
    knishio_molecule_free_deep(broken);
    knishio_wallet_free(s1);
    knishio_wallet_free(r1);
    bench_close(b);

    /* Before a signature nothing is used up. */
    b = bench_open();
    snprintf(b->ledger.redirect, sizeof b->ledger.redirect, "Location: /graphql\r\n");
    e = note(b->client, "first");
    none = knishio_last_unexecuted_molecule();
    b->ledger.redirect[0] = '\0';
    check(e == KNISHIO_ERROR_INVALID_RESPONSE && !none && g_signed_count == 0 && note(b->client, "second") == KNISHIO_SUCCESS
              && same(g_signed[0].position, HEAD_POSITION),
          "a failed head read reserves nothing", NULL);
    knishio_recovery_handle_free(none);
    bench_close(b);

    /* What the caller got wrong is found before the signature. */
    b = bench_open();
    knishio_meta_t *policy = NULL;
    char *hash = NULL;
    knishio_meta_create(&policy, "readPolicy", "not a policy");
    e = knishio_client_create_meta(b->client, "note", "first", &policy, 1, &hash);
    none = knishio_last_unexecuted_molecule();
    snprintf(detail, sizeof detail, "error=%d signatures=%zu", (int)e, g_signed_count);
    check(e == KNISHIO_ERROR_POLICY_INVALID && !hash && !none && g_signed_count == 0
              && note(b->client, "second") == KNISHIO_SUCCESS && g_signed_count == 1
              && same(g_signed[0].position, HEAD_POSITION),
          "invalid input is refused unsigned, and a valid write goes out at the same head", detail);
    knishio_recovery_handle_free(none);
    knishio_meta_free(policy);
    bench_close(b);

    /* Sign-ins. */
    b = bench_open();
    b->stub.close_each = true;
    g_unplug = &b->stub;
    e = sign_in(b->client);
    kept = take_refused();
    stub_listen(&b->stub);
    check(e == KNISHIO_ERROR_NETWORK && same(g_signed[0].position, HEAD_POSITION)
              && same(knishio_recovery_handle_get_molecular_hash(kept), g_signed[0].hash)
              && position_is_spent(b, b->client, g_signed[0].hash, "not sent") && g_signed_count == 1,
          "a sign-in signed at the pointer and not sent leaves the pointer spent", NULL);
    check(resubmits(b->client, kept) && sign_in(b->client) == KNISHIO_SUCCESS && note(b->client, "next") == KNISHIO_SUCCESS,
          "the identical sign-in is accepted, then a normal one and a write", NULL);
    knishio_recovery_handle_free(kept);
    bench_close(b);

    b = bench_open();
    b->stub.close_each = true;
    b->ledger.head_position[0] = '\0';
    g_unplug = &b->stub;
    e = sign_in(b->client);
    stub_listen(&b->stub);
    const knishio_error_t again = sign_in(b->client);
    check(e == KNISHIO_ERROR_NETWORK && again == KNISHIO_SUCCESS && g_signed_count == 2
              && strcasecmp(g_signed[0].position, g_signed[1].position) != 0 && note(b->client, "next") == KNISHIO_SUCCESS,
          "a first sign-in that was not sent is followed by one at another position", NULL);
    const size_t handles = knishio_spent_handles();
    for (size_t i = 0; i < 3; i++) {
        g_unplug = &b->stub;
        b->ledger.head_position[0] = '\0';
        (void)sign_in(b->client);
        stub_listen(&b->stub);
    }
    const size_t kept_records = knishio_spent_handles() - handles;
    snprintf(detail, sizeof detail, "records=%zu", kept_records);
    check(kept_records == 0, "repeated first sign-ins pile up no molecules", detail);
    bench_close(b);

    /* A resubmission that cannot sign in names the molecule, not the sign-in. */
    b = bench_open();
    knishio_recovery_handle_t *lost = lost_write(b);
    knishio_client_t *client = another_client(b, false);
    fail_next(b, f_429, false);
    e = knishio_client_resubmit(client, lost, &response);
    kept = take_refused();
    check(e == KNISHIO_ERROR_HTTP_REQUEST && same(knishio_recovery_handle_get_molecular_hash(kept),
                                                   knishio_recovery_handle_get_molecular_hash(lost)),
          "a resubmission whose sign-in was refused gives the molecule's handle", NULL);
    knishio_client_destroy(client);
    knishio_recovery_handle_free(kept);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

typedef struct { knishio_client_t *client; const char *id; knishio_error_t error; char why[256]; } rival_t;

static void *rival_write(void *arg) {
    rival_t *r = arg;
    r->error = note(r->client, r->id);
    snprintf(r->why, sizeof r->why, "%s", knishio_last_unknown_outcome_reason() ? knishio_last_unknown_outcome_reason() : "");
    return NULL;
}

static void set_head(bench_t *b, const char *position) {
    knishio_wallet_t *w = NULL;
    knishio_wallet_create_simple(&w, g_secret, "USER", position);
    snprintf(b->ledger.head_position, sizeof b->ledger.head_position, "%s", position);
    snprintf(b->ledger.head_address, sizeof b->ledger.head_address, "%s", w->address);
    knishio_wallet_free(w);
}

static void case_process_wide(void) {
    printf("one record for the whole process\n");
    /* Both calls read the same head; the second runs while the first is about to sign. */
    for (int separate = 0; separate < 2; separate++) {
        bench_t *b = bench_open();
        knishio_client_t *other = separate ? another_client(b, true) : b->client;
        rival_t rival = { .client = other, .id = "rival", .error = KNISHIO_SUCCESS };
        g_rival = rival_write;
        g_rival_arg = &rival;
        const knishio_error_t e = note(b->client, "first");
        check(e == KNISHIO_SUCCESS && rival.error == KNISHIO_ERROR_OUTCOME_UNKNOWN && strstr(rival.why, "not sent")
                  && g_signed_count == 1 && stub_count(&b->stub, "ProposeMolecule") == 1,
              separate ? "two clients of one secret, at the same time: one signature"
                       : "two threads, at the same time: one signature", rival.why);
        check(note(other, "next") == KNISHIO_SUCCESS, "  and the other call can write once the head moved", NULL);
        if (separate) knishio_client_destroy(other);
        bench_close(b);
    }

    bench_t *b = bench_open();
    fail_next(b, f_429, false);
    note(b->client, "first");
    knishio_client_t *other = another_client(b, true);
    check(position_is_spent(b, other, g_signed[0].hash, "refused"), "a second client of the secret does not sign there", NULL);
    knishio_client_destroy(b->client);
    b->client = another_client(b, true);
    check(position_is_spent(b, b->client, g_signed[0].hash, "refused"), "nor does a new client after the first is gone", NULL);

    /* Settings do not clear it. */
    char *foreign = NULL;
    knishio_generate_secret("proposal-outcome-foreign", 2048, &foreign);
    knishio_client_clear_auth(b->client);
    knishio_client_set_secret(b->client, foreign);
    knishio_client_set_cell_slug(b->client, "elsewhere");
    knishio_client_set_secret(b->client, g_secret);
    check(position_is_spent(b, b->client, g_signed[0].hash, "refused"), "nor after another secret, another cell and a logout", NULL);
    knishio_free(foreign);
    knishio_client_destroy(other);
    bench_close(b);

    /* A molecule the caller builds and the client signs. */
    b = bench_open();
    knishio_wallet_t *s1 = NULL, *r1 = NULL, *s2 = NULL, *r2 = NULL;
    knishio_molecule_t *one = prebuilt(b->client, "one", &s1, &r1);
    knishio_molecule_t *two = prebuilt(b->client, "two", &s2, &r2);
    const knishio_error_t signed_one = knishio_client_sign_molecule(b->client, one, g_bundle);
    const knishio_error_t signed_two = knishio_client_sign_molecule(b->client, two, g_bundle);
    check(signed_one == KNISHIO_SUCCESS && signed_two == KNISHIO_ERROR_OUTCOME_UNKNOWN && g_signed_count == 1,
          "two molecules built by the caller at one position: the client signs one", NULL);
    knishio_molecule_free_deep(one);
    knishio_molecule_free_deep(two);
    knishio_wallet_free(s1);
    knishio_wallet_free(r1);
    knishio_wallet_free(s2);
    knishio_wallet_free(r2);
    bench_close(b);

    /* Nothing is forgotten, however many molecules follow. */
    b = bench_open();
    b->ledger.stored_status = "rejected";
    b->ledger.rejection_moves_head = true;
    for (int i = 0; i < 6; i++) {
        if (i % 2) fail_next(b, f_rejected, true);
        note(b->client, "one of many");
    }
    const size_t many = g_signed_count;
    bool refused = many == 6;
    for (size_t i = 0; i < many; i++) {
        set_head(b, g_signed[i].position);
        refused = refused && position_is_spent(b, b->client, g_signed[i].hash, i % 2 ? "rejected" : "accepted");
    }
    check(refused && g_signed_count == many, "a head that goes back to any earlier position is refused, not signed", NULL);
    bench_close(b);

    /* An unknown sign-in stays unknown when sending it again is refused. */
    b = bench_open();
    knishio_recovery_handle_t *write = lost_write(b);
    b->ledger.head_position[0] = '\0';
    fail_next(b, f_drop, false);
    sign_in(b->client);
    knishio_recovery_handle_t *login = take_handle();
    knishio_graphql_response_t *response = NULL;
    fail_next(b, f_429, false);
    const knishio_error_t again = knishio_client_resubmit(b->client, login, &response);
    const size_t posts = stub_count(&b->stub, "ProposeMolecule");
    knishio_client_t *fresh = another_client(b, false);
    const knishio_error_t implicit = knishio_client_resubmit(fresh, write, &response);
    knishio_recovery_handle_t *named = take_handle();
    check(again == KNISHIO_ERROR_HTTP_REQUEST && implicit == KNISHIO_ERROR_OUTCOME_UNKNOWN && named == login
              && stub_count(&b->stub, "ProposeMolecule") == posts,
          "unknown, then HTTP 429: no implicit sign-in competes with it", NULL);
    knishio_recovery_handle_free(named);
    knishio_recovery_handle_free(login);
    knishio_recovery_handle_free(write);
    knishio_client_destroy(fresh);
    bench_close(b);

    /* A refused sign-in, or a lost one at another endpoint, is not in the way. */
    b = bench_open();
    bench_t *elsewhere = bench_open();
    write = lost_write(b);
    elsewhere->ledger.head_position[0] = '\0';
    fail_next(elsewhere, f_drop, false);
    const knishio_error_t lost_there = sign_in(elsewhere->client);
    set_head(b, "f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6");
    fail_next(b, f_429, false);
    const knishio_error_t refused_here = sign_in(b->client);
    fresh = another_client(b, false);
    check(lost_there == KNISHIO_ERROR_OUTCOME_UNKNOWN && refused_here == KNISHIO_ERROR_HTTP_REQUEST && resubmits(fresh, write),
          "a refused sign-in, or a lost one at another endpoint, does not stop the implicit one", NULL);
    knishio_client_destroy(fresh);
    knishio_recovery_handle_free(write);
    bench_close(elsewhere);
    bench_close(b);

    /* A handle this process knows nothing about, as after a restart. */
    b = bench_open();
    knishio_wallet_t *s8 = NULL, *r8 = NULL;
    knishio_molecule_t *before_restart = prebuilt(b->client, "before-restart", &s8, &r8);
    char *molecule = NULL, *stored = NULL, endpoint[64];
    uri_of(b, endpoint);
    knishio_molecule_to_json(before_restart, &molecule);
    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "molecularHash", before_restart->molecular_hash);
    cJSON_AddStringToObject(root, "recoverySecret", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    cJSON_AddStringToObject(root, "uri", endpoint);
    cJSON_AddRawToObject(root, "molecule", molecule);
    stored = cJSON_PrintUnformatted(root);
    knishio_recovery_handle_t *restored = NULL;
    knishio_recovery_handle_deserialize(stored, &restored);
    fresh = another_client(b, false);
    fail_next(b, f_429, false);
    const knishio_error_t no_session = knishio_client_resubmit(fresh, restored, &response);
    check(no_session == KNISHIO_ERROR_HTTP_REQUEST
              && position_is_spent(b, b->client, before_restart->molecular_hash, "unresolved") && resubmits(fresh, restored),
          "a stored handle claims its position before anything is sent", NULL);
    cJSON_Delete(root);
    cJSON_free(stored);
    knishio_free(molecule);
    knishio_client_destroy(fresh);
    knishio_recovery_handle_free(restored);
    knishio_molecule_free_deep(before_restart);
    knishio_wallet_free(s8);
    knishio_wallet_free(r8);
    bench_close(b);

    /* The way out of a rejection for a temporary reason. */
    b = bench_open();
    fail_next(b, f_rejected, false);
    note(b->client, "first");
    knishio_recovery_handle_t *rejected = take_refused();
    note(b->client, "second");
    const char *why = knishio_last_unknown_outcome_reason();
    check(rejected && why && strstr(why, "resubmit") && strstr(why, "temporary"), "a rejection explains the way out", why);
    check(resubmits(b->client, rejected) && writes_at_new_head(b, b->client, g_signed[0].position),
          "and the identical molecule may be accepted later", NULL);
    knishio_recovery_handle_free(rejected);
    bench_close(b);
}

static void case_encrypted_session(void) {
    printf("encrypted session\n");
    bench_t *b = bench_open();
    char *validator_secret = NULL;
    knishio_wallet_t *validator = NULL, *session = NULL;
    knishio_generate_secret("proposal-outcome-validator", 2048, &validator_secret);
    knishio_wallet_create_simple(&validator, validator_secret, "AUTH", HEAD_POSITION);
    knishio_wallet_create_simple(&session, g_secret, "AUTH", TOKEN_POSITION);
    b->ledger.validator = validator;
    b->ledger.session_pubkey = session->pubkey;
    knishio_client_set_cipher_context(b->client, validator->pubkey, session);
    knishio_client_set_encryption(b->client, true);

    check(note(b->client, "ok") == KNISHIO_SUCCESS && b->ledger.last_inner && strstr(b->ledger.last_inner, "knishioRecovery")
              && stub_count(&b->stub, "knishioRecovery") == 0 && stub_count(&b->stub, "ProposeMolecule") == 0,
          "control: accepted; the receipt digest is only inside the envelope", NULL);
    fail_next(b, f_drop, true);
    const size_t envelopes = stub_count(&b->stub, "CipherHash");
    knishio_error_t e = note(b->client, "lost");
    knishio_recovery_handle_t *lost = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && stub_count(&b->stub, "CipherHash") == envelopes + 1,
          "a lost reply is unknown after one POST", NULL);
    check(resolve(b->client, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED && b->ledger.last_inner
              && strstr(b->ledger.last_inner, "RecoverMolecule") && stub_count(&b->stub, "RecoverMolecule") == 0,
          "the recovery goes through the encrypted transport", NULL);
    knishio_recovery_handle_free(lost);

    /* Encryption wanted, but the sign-in that would bring the keys was lost. */
    knishio_client_t *keyless = another_client(b, false);
    knishio_client_set_encryption(keyless, true);
    fail_next(b, f_drop, true);
    e = knishio_client_authenticate(keyless, g_secret, true);
    lost = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && resolve(keyless, lost) == KNISHIO_MOLECULE_STATUS_ACCEPTED,
          "a lost encrypted sign-in resolves although the session has no keys yet", NULL);
    knishio_recovery_handle_free(lost);
    knishio_client_destroy(keyless);

    bench_close(b);
    knishio_wallet_free(validator);
    knishio_wallet_free(session);
    knishio_free(validator_secret);
}

static void case_batch_claims(void) {
    printf("claiming three shadow wallets, the second reply lost\n");
    bench_t *b = bench_open();
    fail_next(b, f_drop, true);
    b->ledger.fault_at++;
    knishio_claim_shadow_wallets_params_t p = { .token = "TOK" };
    knishio_claim_shadow_wallets_result_t *r = NULL;
    knishio_error_t e = knishio_client_claim_shadow_wallets(b->client, &p, &r);
    char sent[80], detail[96];
    last_proposal_hash(b, sent);
    knishio_recovery_handle_t *lost = take_handle();
    snprintf(detail, sizeof detail, "error=%d proposals=%zu reported=%zu", (int)e, stub_count(&b->stub, "ProposeMolecule"),
             r ? r->result_count : 0);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && stub_count(&b->stub, "ProposeMolecule") == 2
              && r && !r->success && r->result_count == 1 && r->results[0]->success
              && same(knishio_recovery_handle_get_molecular_hash(lost), sent),
          "the batch stops, reports the first claim and names the lost one", detail);
    knishio_claim_shadow_wallets_result_free(r);
    knishio_recovery_handle_free(lost);
    bench_close(b);
}

/* A molecule the caller builds and signs at the head. */
/* An unsigned note whose source wallet the caller made at `position`, or NULL when the SDK refuses to
 * build one: an atom takes positions of 64 characters only. */
static knishio_molecule_t *noted_at(const char *position, knishio_wallet_t **source, knishio_wallet_t **remainder) {
    knishio_molecule_t *m = NULL;
    char *next = NULL;
    const char *keys[] = { "n" };
    const char *values[] = { "own wallet" };
    knishio_generate_position(&next);
    if (knishio_wallet_create_simple(source, g_secret, "USER", position) != KNISHIO_SUCCESS
        || knishio_wallet_create_simple(remainder, g_secret, "USER", next) != KNISHIO_SUCCESS
        || knishio_molecule_create(&m, g_secret, g_bundle, *source, *remainder, "public", NULL) != KNISHIO_SUCCESS
        || knishio_molecule_init_meta(m, "note", "own", keys, values, 1) != KNISHIO_SUCCESS
        || knishio_molecule_generate_hash(m) != KNISHIO_SUCCESS) {
        knishio_molecule_free_deep(m);
        m = NULL;
    }
    knishio_free(next);
    return m;
}

/* The same one-time key under two spellings of its position: the second molecule is not signed. With
 * `edited`, the caller wrote the second spelling into a built molecule. */
static void same_key(const char *name, const char *first, const char *second, bool edited) {
    bench_t *b = bench_open();
    knishio_wallet_t *s1 = NULL, *r1 = NULL, *s2 = NULL, *r2 = NULL;
    knishio_molecule_t *one = noted_at(first, &s1, &r1);
    knishio_molecule_t *two = noted_at(edited ? first : second, &s2, &r2);
    if (edited) {
        knishio_free(two->atoms[0]->position);
        two->atoms[0]->position = strdup(second);
        knishio_molecule_generate_hash(two);
    }
    const bool same_address = same(s1->address, s2->address);
    const knishio_error_t a = knishio_client_sign_molecule(b->client, one, g_bundle);
    const knishio_error_t c = knishio_client_sign_molecule(b->client, two, g_bundle);
    char detail[96];
    snprintf(detail, sizeof detail, "errors=%d,%d signatures=%zu same key=%d", (int)a, (int)c, g_signed_count, (int)same_address);
    check(same_address && a == KNISHIO_SUCCESS && c == KNISHIO_ERROR_OUTCOME_UNKNOWN && g_signed_count == 1, name, detail);
    knishio_molecule_free_deep(one);
    knishio_molecule_free_deep(two);
    knishio_wallet_free(s1);
    knishio_wallet_free(r1);
    knishio_wallet_free(s2);
    knishio_wallet_free(r2);
    bench_close(b);
}

static void case_spellings(void) {
    printf("one position, several spellings\n");
    static const char ZERO[] = "00a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    static const char UPPER[] = "00A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1";
    static const char LONGER[] = "0000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    bench_t *b = bench_open();
    set_head(b, ZERO);
    fail_next(b, f_429, false);
    note(b->client, "first");
    set_head(b, UPPER);
    const knishio_error_t upper = note(b->client, "second");
    set_head(b, ZERO + 2);
    const knishio_error_t shorter = note(b->client, "third");
    set_head(b, LONGER);
    const knishio_error_t longer = note(b->client, "fourth");
    char detail[96];
    snprintf(detail, sizeof detail, "errors=%d,%d,%d signatures=%zu", (int)upper, (int)shorter, (int)longer, g_signed_count);
    check(upper == KNISHIO_ERROR_OUTCOME_UNKNOWN && shorter == KNISHIO_ERROR_INVALID_RESPONSE
              && longer == KNISHIO_ERROR_INVALID_RESPONSE && g_signed_count == 1,
          "a head in upper case is refused as used, one of another length as malformed", detail);
    bench_close(b);

    same_key("a caller's wallet in upper case", ZERO, UPPER, false);
    static const char PHRASE[] = "a phrase of sixty-four characters is hashed before it makes a key";
    char phrase[65], *digest = NULL;
    snprintf(phrase, sizeof phrase, "%s", PHRASE);
    knishio_shake256_hash(phrase, 256, &digest);
    same_key("a phrase, and the hash its key is made from", phrase, digest, false);
    knishio_free(digest);
    same_key("without its leading zeros, written into the atom", ZERO, ZERO + 2, true);
    same_key("with more leading zeros, written into the atom", ZERO, LONGER, true);
    knishio_wallet_t *s = NULL, *r = NULL;
    knishio_molecule_t *shorter_one = noted_at(ZERO + 2, &s, &r);
    check(!shorter_one, "a caller's wallet at a shorter position does not make a molecule", NULL);
    knishio_wallet_free(s);
    knishio_wallet_free(r);
}

static knishio_molecule_t *prebuilt(knishio_client_t *client, const char *id, knishio_wallet_t **source,
                                    knishio_wallet_t **remainder) {
    knishio_molecule_t *m = NULL;
    char *position = NULL;
    const char *keys[] = { "n" };
    const char *values[] = { id };
    knishio_generate_position(&position);
    if (knishio_client_get_source_wallet_continuid(client, "USER", source) != KNISHIO_SUCCESS
        || knishio_wallet_create_simple(remainder, g_secret, "USER", position) != KNISHIO_SUCCESS
        || knishio_molecule_create(&m, g_secret, g_bundle, *source, *remainder, "public", NULL) != KNISHIO_SUCCESS
        || knishio_molecule_init_meta(m, "note", id, keys, values, 1) != KNISHIO_SUCCESS
        || knishio_molecule_generate_hash(m) != KNISHIO_SUCCESS
        || knishio_molecule_sign(m, g_bundle, false, true) != KNISHIO_SUCCESS) {
        fprintf(stdout, "cannot build a molecule\n");
        exit(2);
    }
    knishio_free(position);
    return m;
}

static void case_caller_signed(void) {
    printf("molecules the caller signed\n");
    bench_t *b = bench_open();
    knishio_wallet_t *s1 = NULL, *r1 = NULL, *s2 = NULL, *r2 = NULL;
    knishio_molecule_t *first = prebuilt(b->client, "first", &s1, &r1);
    knishio_molecule_t *second = prebuilt(b->client, "second", &s2, &r2);
    char *hash = NULL;
    fail_next(b, f_drop, false);
    knishio_error_t e = knishio_client_propose_molecule(b->client, first, &hash);
    char *receipt = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, false);
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !hash, "a lost reply is unknown", NULL);
    e = knishio_client_propose_molecule(b->client, second, &hash);
    knishio_recovery_handle_t *lost = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && stub_count(&b->stub, "ProposeMolecule") == 1
              && same(knishio_recovery_handle_get_molecular_hash(lost), first->molecular_hash),
          "another molecule signed at that position is not sent", NULL);
    e = knishio_client_propose_molecule(b->client, first, &hash);
    char *receipt_again = proposal_part(stub_last(&b->stub, "ProposeMolecule")->body, false);
    check(e == KNISHIO_SUCCESS && same(hash, first->molecular_hash) && receipt && same(receipt, receipt_again),
          "the same molecule goes out again with its first receipt", receipt);
    knishio_free(hash);
    hash = NULL;

    static const char FAR_POSITION[] = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
    static const char TLS_POSITION[] = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
    static const char LAST_POSITION[] = "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";
    knishio_wallet_t *s5 = NULL, *r5 = NULL, *s6 = NULL, *r6 = NULL, *s7 = NULL, *r7 = NULL;
    set_head(b, FAR_POSITION);
    knishio_molecule_t *unsent_one = prebuilt(b->client, "unsent-one", &s5, &r5);
    knishio_molecule_t *unsent_two = prebuilt(b->client, "unsent-two", &s6, &r6);
    set_head(b, TLS_POSITION);
    knishio_molecule_t *over_tls = prebuilt(b->client, "tls", &s7, &r7);
    set_head(b, LAST_POSITION);
    knishio_client_t *nowhere = client_at("http://127.0.0.1:1/graphql", true);
    knishio_recovery_handle_t *before = knishio_last_unknown_outcome();
    e = knishio_client_propose_molecule(nowhere, unsent_one, &hash);
    knishio_recovery_handle_t *after = knishio_last_unknown_outcome();
    knishio_recovery_handle_t *unsent = knishio_last_unexecuted_molecule();
    check(e == KNISHIO_ERROR_NETWORK && before == after
              && same(knishio_recovery_handle_get_molecular_hash(unsent), unsent_one->molecular_hash),
          "a refused connection is an ordinary network error, with the handle", NULL);
    knishio_recovery_handle_free(unsent);
    check(knishio_client_propose_molecule(nowhere, unsent_two, &hash) == KNISHIO_ERROR_OUTCOME_UNKNOWN
              && knishio_client_propose_molecule(nowhere, unsent_one, &hash) == KNISHIO_ERROR_NETWORK,
          "its position is spent for another molecule, and it may be tried again", NULL);
    knishio_recovery_handle_free(before);
    knishio_recovery_handle_free(after);
    knishio_client_destroy(nowhere);

    /* A server that does not speak TLS: the handshake fails before anything is sent. */
    char tls[64];
    snprintf(tls, sizeof tls, "https://127.0.0.1:%u/graphql", (unsigned)b->stub.port);
    knishio_client_t *secure = client_at(tls, true);
    e = knishio_client_propose_molecule(secure, over_tls, &hash);
    check(e == KNISHIO_ERROR_NETWORK, "a failed TLS handshake is an ordinary network error", NULL);
    knishio_client_destroy(secure);

    /* The standalone GraphQL client. */
    char uri[64];
    uri_of(b, uri);
    knishio_graphql_client_t *gql = NULL;
    knishio_graphql_client_create(&gql, uri, "public");
    knishio_graphql_client_set_debug(gql, true);
    knishio_proposal_result_t *result = NULL;
    knishio_wallet_t *s3 = NULL, *r3 = NULL, *s4 = NULL, *r4 = NULL;
    knishio_molecule_t *third = prebuilt(b->client, "third", &s3, &r3);
    knishio_molecule_t *fourth = prebuilt(b->client, "fourth", &s4, &r4);
    fail_next(b, f_drop, false);
    const size_t posts = stub_count(&b->stub, "ProposeMolecule");
    e = knishio_graphql_propose_molecule(gql, third, &result);
    knishio_recovery_handle_t *standalone = take_handle();
    check(e == KNISHIO_ERROR_OUTCOME_UNKNOWN && !result && stub_count(&b->stub, "ProposeMolecule") == posts + 1
              && same(knishio_recovery_handle_get_molecular_hash(standalone), third->molecular_hash),
          "knishio_graphql_propose_molecule: a lost reply is unknown after one POST", NULL);
    fail_next(b, f_429, false);
    e = knishio_graphql_propose_molecule(gql, third, &result);
    knishio_recovery_handle_t *refused = take_refused();
    check(e == KNISHIO_ERROR_HTTP_REQUEST && !result
              && same(knishio_recovery_handle_get_molecular_hash(refused), third->molecular_hash)
              && knishio_graphql_propose_molecule(gql, fourth, &result) == KNISHIO_ERROR_OUTCOME_UNKNOWN && !result
              && stub_count(&b->stub, "ProposeMolecule") == posts + 2,
          "knishio_graphql_propose_molecule: another molecule at a refused one's position is not sent", NULL);
    knishio_recovery_handle_free(refused);
    e = knishio_graphql_propose_molecule(gql, third, &result);
    check(e == KNISHIO_SUCCESS && knishio_proposal_result_is_success(result)
              && same(knishio_proposal_result_get_hash(result), third->molecular_hash),
          "knishio_graphql_propose_molecule: an accepted molecule", NULL);
    knishio_proposal_result_free(result);
    knishio_graphql_client_free(gql);

    /* Any other mutation is sent once too; a query is still repeated by the transport. */
    char *out = NULL;
    e = knishio_client_execute_mutation(b->client, "mutation DropMe { __typename }", NULL, &out);
    check(e == KNISHIO_ERROR_NETWORK && stub_count(&b->stub, "mutation DropMe") == 1,
          "a raw mutation on a dropped, reused connection is sent once", NULL);
    knishio_client_execute_query(b->client, "query Warm { __typename }", NULL, &out);
    knishio_free(out);
    out = NULL;
    e = knishio_client_execute_query(b->client, "query DropMe { __typename }", NULL, &out);
    check(e == KNISHIO_ERROR_NETWORK && stub_count(&b->stub, "query DropMe") == 2,
          "control: a query on a dropped, reused connection is sent again", NULL);

    knishio_free(receipt);
    knishio_free(receipt_again);
    knishio_recovery_handle_free(standalone);
    knishio_recovery_handle_free(lost);
    knishio_molecule_free_deep(first);
    knishio_molecule_free_deep(second);
    knishio_molecule_free_deep(third);
    knishio_molecule_free_deep(unsent_one);
    knishio_molecule_free_deep(unsent_two);
    knishio_molecule_free_deep(over_tls);
    knishio_wallet_free(s5);
    knishio_wallet_free(r5);
    knishio_wallet_free(s6);
    knishio_wallet_free(r6);
    knishio_wallet_free(s7);
    knishio_wallet_free(r7);
    knishio_molecule_free_deep(fourth);
    knishio_wallet_free(s3);
    knishio_wallet_free(r3);
    knishio_wallet_free(s4);
    knishio_wallet_free(r4);
    knishio_wallet_free(s1);
    knishio_wallet_free(r1);
    knishio_wallet_free(s2);
    knishio_wallet_free(r2);
    bench_close(b);
}

/* Everything the SDK wrote to stderr (debug logging on) names no recovery secret and no signature. */
static void case_nothing_logged(const char *log_path) {
    printf("logs\n");
    fflush(stderr);
    FILE *f = fopen(log_path, "r");
    char *text = calloc(1, 1 << 22);
    const size_t len = f && text ? fread(text, 1, (1 << 22) - 1, f) : 0;
    if (f) fclose(f);
    bool clean = true;
    for (size_t i = 0; text && i < g_secret_count; i++) {
        clean = clean && strstr(text, g_secrets[i]) == NULL;
    }
    char detail[64];
    snprintf(detail, sizeof detail, "%zu bytes, %zu secrets", len, g_secret_count);
    check(len > 0 && text && g_secret_count > 10 && clean && !strstr(text, "recoverySecret")
              && !strstr(text, "otsFragment") && strstr(text, "Outcome unknown for molecule"),
          "no recovery secret and no signed molecule in the debug log", detail);
    free(text);
    remove(log_path);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char log_path[64];
    snprintf(log_path, sizeof log_path, "proposal_outcome.%ld.log", (long)getpid());
    if (!freopen(log_path, "w", stderr)) return 2;
    signal(SIGPIPE, SIG_IGN);  /* the stub answers clients that are gone */
    knishio_logging_init();
    knishio_logging_set_level(KNISHIO_LOG_DEBUG);

    case_digest();
    case_outcome_table();
    case_position_guard();
    case_resubmit();
    case_session_exit();
    case_redirects();
    case_resolve_sources();
    case_lost_login();
    case_refused_login();
    case_signed_not_sent();
    case_process_wide();
    case_encrypted_session();
    case_batch_claims();
    case_caller_signed();
    case_spellings();
    case_nothing_logged(log_path);

    knishio_free(g_bundle);
    knishio_free(g_secret);
    printf("%s (%d failure%s)\n", g_failures ? "FAIL" : "PASS", g_failures, g_failures == 1 ? "" : "s");
    return g_failures ? 1 : 0;
}
