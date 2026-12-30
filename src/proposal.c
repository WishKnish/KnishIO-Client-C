/**
 * @file proposal.c
 * @brief Sends a signed molecule once, says what became of it, and recovers a lost outcome
 */

#include "proposal_internal.h"

#include "knishio/client_ops.h"
#include "knishio/crypto/shake256.h"
#include "knishio/utils/logging.h"
#include "knishio/utils/memory.h"
#include "client_internal.h"
#include "graphql_internal.h"
#include "http_internal.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <cjson/cJSON.h>

/* The validator's reason when it already stores the hash, whatever that copy's status is. */
static const char DUPLICATE_REASON[] = "Molecule with this hash already exists";

static const char PROPOSE_MUTATION[] =
    "mutation ProposeMolecule($molecule: MoleculeInput!) {"
    "  ProposeMolecule(molecule: $molecule) { molecularHash status reason payload }"
    "}";

static const char RECOVER_MUTATION[] =
    "mutation($molecularHash:String!,$recoverySecret:String!){"
    "RecoverMolecule(molecularHash:$molecularHash,recoverySecret:$recoverySecret){molecularHash status reason}}";

static const char STATUS_QUERY[] =
    "query($hash:String!){moleculeStatus(hash:$hash){molecularHash status reason}}";

/* ---------------------------------------------------------------- recovery handle */

struct knishio_recovery_handle {
    atomic_int references;  /* the caller's handle, the client's record and the thread's last one */
    char* molecular_hash;
    char* secret;
    char* uri;
    char* cell_slug;        /* or NULL */
    char* molecule;         /* the signed MoleculeInput as JSON, exactly as proposed */
    char* position;         /* its signing position as canonical_position() spells it, or NULL */
    char* bundle;           /* the signing identity, or NULL */
    bool is_login;          /* a U molecule: public, proposed without a session */
};

static knishio_recovery_handle_t* retain(const knishio_recovery_handle_t* handle) {
    knishio_recovery_handle_t* shared = (knishio_recovery_handle_t*)handle;
    atomic_fetch_add(&shared->references, 1);
    return shared;
}

void knishio_recovery_handle_free(knishio_recovery_handle_t* handle) {
    if (!handle || atomic_fetch_sub(&handle->references, 1) != 1) {
        return;
    }
    if (handle->secret) {
        knishio_secure_free(handle->secret, strlen(handle->secret));
    }
    knishio_free(handle->molecular_hash);
    knishio_free(handle->uri);
    knishio_free(handle->cell_slug);
    knishio_free(handle->molecule);
    knishio_free(handle->position);
    knishio_free(handle->bundle);
    knishio_free(handle);
}

const char* knishio_recovery_handle_get_molecular_hash(const knishio_recovery_handle_t* handle) {
    return handle ? handle->molecular_hash : NULL;
}

const char* knishio_recovery_handle_get_uri(const knishio_recovery_handle_t* handle) {
    return handle ? handle->uri : NULL;
}

const char* knishio_recovery_handle_get_cell_slug(const knishio_recovery_handle_t* handle) {
    return handle ? handle->cell_slug : NULL;
}

/* A copy of `text`, or NULL for NULL; clears *ok when the copy cannot be allocated. */
static char* copy_text(const char* text, bool* ok) {
    char* copy = text ? knishio_strdup(text) : NULL;
    if (text && !copy) {
        *ok = false;
    }
    return copy;
}

/* The atom whose position signs the molecule: the one with the lowest index. */
static const knishio_atom_t* signing_atom(const knishio_molecule_t* molecule) {
    const knishio_atom_t* first = NULL;
    for (size_t i = 0; i < molecule->atom_count; i++) {
        const knishio_atom_t* atom = molecule->atoms[i];
        if (atom && (!first || atom->index < first->index)) {
            first = atom;
        }
    }
    return first;
}

/* One spelling for every text that names the same one-time key: the wallet key adds the position to the
 * secret as a number, after hashing a position that is not hexadecimal. So: lowercase, no leading
 * zeros. NULL for NULL; clears *ok when out of memory. */
static char* canonical_position(const char* position, bool* ok) {
    if (!position) {
        return NULL;
    }
    char* digest = NULL;
    if (!position[0] || position[strspn(position, "0123456789abcdefABCDEF")]) {
        if (!knishio_shake256_hash(position, 256, &digest)) {
            *ok = false;
            return NULL;
        }
        position = digest;
    }
    char* canonical = copy_text(position + strspn(position, "0"), ok);
    for (char* c = canonical; c && *c; c++) {
        if (*c >= 'A' && *c <= 'F') {
            *c = (char)(*c - 'A' + 'a');
        }
    }
    knishio_free(digest);
    return canonical;
}

/* A handle with a new recovery secret for `molecule`, whose hash is generated, about to be signed for
 * `bundle` and to go to `uri`. handle_complete() adds the signed molecule. */
static knishio_error_t handle_prepare(const knishio_molecule_t* molecule, const char* bundle, const char* uri,
                                      const char* cell_slug, knishio_recovery_handle_t** out) {
    knishio_recovery_handle_t* handle = knishio_calloc(1, sizeof(*handle));
    if (!handle) {
        return KNISHIO_ERROR_MEMORY;
    }
    atomic_init(&handle->references, 1);
    const knishio_atom_t* first = signing_atom(molecule);
    bool ok = true;
    handle->is_login = first && first->isotope == KNISHIO_ISOTOPE_U;
    handle->position = canonical_position(first ? first->position : NULL, &ok);
    handle->bundle = copy_text(molecule->bundle ? molecule->bundle : bundle, &ok);
    handle->molecular_hash = copy_text(molecule->molecular_hash, &ok);
    handle->uri = copy_text(uri, &ok);
    handle->cell_slug = copy_text(molecule->cell_slug && molecule->cell_slug[0] ? molecule->cell_slug : cell_slug, &ok);
    knishio_error_t error = ok ? KNISHIO_SUCCESS : KNISHIO_ERROR_MEMORY;

    uint8_t random[KNISHIO_RECOVERY_HEX_LENGTH / 2];
    if (error == KNISHIO_SUCCESS
        && (!knishio_random_bytes(random, sizeof random)
            || !knishio_binary_to_hex(random, sizeof random, &handle->secret))) {
        error = KNISHIO_ERROR_CRYPTO;
    }
    knishio_secure_zero(random, sizeof random);
    if (error != KNISHIO_SUCCESS) {
        knishio_recovery_handle_free(handle);
        return error;
    }
    *out = handle;
    return KNISHIO_SUCCESS;
}

/* Adds the molecule, now signed. Until then the handle cannot be sent or serialized. */
static knishio_error_t handle_complete(knishio_recovery_handle_t* handle, const knishio_molecule_t* molecule) {
    return knishio_molecule_to_json(molecule, &handle->molecule);
}

/* The handle of a molecule that is signed already. */
static knishio_error_t handle_create(const knishio_molecule_t* molecule, const char* uri, const char* cell_slug,
                                     knishio_recovery_handle_t** out) {
    knishio_error_t error = handle_prepare(molecule, NULL, uri, cell_slug, out);
    if (error == KNISHIO_SUCCESS) {
        error = handle_complete(*out, molecule);
        if (error != KNISHIO_SUCCESS) {
            knishio_recovery_handle_free(*out);
            *out = NULL;
        }
    }
    return error;
}

bool knishio_recovery_digest(const char* molecular_hash, const char* secret,
                             char digest[KNISHIO_RECOVERY_HEX_LENGTH + 1]) {
    static const char format[] = "knishio-recovery:v1:%s:%s";
    if (!molecular_hash || !secret) {
        return false;
    }
    const size_t size = sizeof format + strlen(molecular_hash) + strlen(secret);
    char* input = knishio_malloc(size);
    if (!input) {
        return false;
    }
    (void)snprintf(input, size, format, molecular_hash, secret);
    char* hex = NULL;
    const bool ok = knishio_shake256_hash(input, 256, &hex) && strlen(hex) == KNISHIO_RECOVERY_HEX_LENGTH;
    if (ok) {
        memcpy(digest, hex, KNISHIO_RECOVERY_HEX_LENGTH + 1);
    }
    knishio_free(hex);
    knishio_secure_free(input, strlen(input));
    return ok;
}

knishio_error_t knishio_recovery_handle_serialize(const knishio_recovery_handle_t* handle, char** json) {
    if (!handle || !json || !handle->molecule) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *json = NULL;
    cJSON* root = cJSON_CreateObject();
    const bool built = root
        && cJSON_AddStringToObject(root, "molecularHash", handle->molecular_hash)
        && cJSON_AddStringToObject(root, "recoverySecret", handle->secret)
        && cJSON_AddStringToObject(root, "uri", handle->uri)
        && (handle->cell_slug ? cJSON_AddStringToObject(root, "cellSlug", handle->cell_slug)
                              : cJSON_AddNullToObject(root, "cellSlug"))
        && cJSON_AddRawToObject(root, "molecule", handle->molecule);
    *json = built ? cJSON_PrintUnformatted(root) : NULL;
    cJSON_Delete(root);
    return *json ? KNISHIO_SUCCESS : KNISHIO_ERROR_MEMORY;
}

static const char* text_member(const cJSON* node, const char* name) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node, name));
}

knishio_error_t knishio_recovery_handle_deserialize(const char* json, knishio_recovery_handle_t** handle) {
    if (!json || !handle) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *handle = NULL;
    cJSON* root = cJSON_ParseWithOpts(json, NULL, true);
    const cJSON* molecule = cJSON_GetObjectItemCaseSensitive(root, "molecule");
    const char* hash = text_member(root, "molecularHash");
    const char* molecule_hash = text_member(molecule, "molecularHash");
    const char* secret = text_member(root, "recoverySecret");
    const char* uri = text_member(root, "uri");
    const cJSON* atom = NULL;
    const cJSON* first = NULL;
    double lowest = 0;
    cJSON_ArrayForEach(atom, cJSON_GetObjectItemCaseSensitive(molecule, "atoms")) {
        const cJSON* index = cJSON_GetObjectItemCaseSensitive(atom, "index");
        const double value = cJSON_IsNumber(index) ? index->valuedouble : 0;
        if (!first || value < lowest) {
            first = atom;
            lowest = value;
        }
    }
    if (!hash || !hash[0] || !molecule_hash || strcmp(hash, molecule_hash) != 0 || !uri || !uri[0] || !first
        || !secret || strlen(secret) != KNISHIO_RECOVERY_HEX_LENGTH || !knishio_is_valid_hex(secret)) {
        cJSON_Delete(root);
        return KNISHIO_ERROR_INVALID_JSON;
    }

    knishio_recovery_handle_t* read = knishio_calloc(1, sizeof(*read));
    bool ok = read != NULL;
    if (read) {
        const char* isotope = text_member(first, "isotope");
        atomic_init(&read->references, 1);
        read->is_login = isotope && strcmp(isotope, "U") == 0;
        read->molecular_hash = copy_text(hash, &ok);
        read->secret = copy_text(secret, &ok);
        read->uri = copy_text(uri, &ok);
        read->cell_slug = copy_text(text_member(root, "cellSlug"), &ok);
        read->position = canonical_position(text_member(first, "position"), &ok);
        read->bundle = copy_text(text_member(molecule, "bundle"), &ok);
        read->molecule = cJSON_PrintUnformatted(molecule);
        ok = ok && read->molecule;
    }
    cJSON_Delete(root);
    if (!ok) {
        knishio_recovery_handle_free(read);
        return KNISHIO_ERROR_MEMORY;
    }
    *handle = read;
    return KNISHIO_SUCCESS;
}

/* ---------------------------------------------------------------- this thread's last unknown outcome */

typedef struct {
    knishio_recovery_handle_t* handle;
    char* reason;
    knishio_recovery_handle_t* unexecuted;  /* the last molecule signed but not accepted */
} last_unknown_t;

static pthread_once_t last_unknown_once = PTHREAD_ONCE_INIT;
static pthread_key_t last_unknown_key;
static bool last_unknown_ready = false;

static void last_unknown_free(void* value) {
    last_unknown_t* last = value;
    knishio_recovery_handle_free(last->handle);
    knishio_recovery_handle_free(last->unexecuted);
    knishio_free(last->reason);
    knishio_free(last);
}

static void last_unknown_setup(void) {
    last_unknown_ready = pthread_key_create(&last_unknown_key, last_unknown_free) == 0;
}

static last_unknown_t* last_unknown(void) {
    (void)pthread_once(&last_unknown_once, last_unknown_setup);
    return last_unknown_ready ? pthread_getspecific(last_unknown_key) : NULL;
}

/* Makes room for this thread's record before a molecule is sent, so that reporting an unknown
 * outcome afterwards cannot fail for lack of memory. */
static last_unknown_t* last_unknown_reserve(void) {
    last_unknown_t* last = last_unknown();
    if (!last && last_unknown_ready) {
        last = knishio_calloc(1, sizeof(*last));
        if (last && pthread_setspecific(last_unknown_key, last) != 0) {
            knishio_free(last);
            last = NULL;
        }
    }
    return last;
}

/* Reports `handle`, or NULL when it is no longer kept, as this thread's unknown outcome; takes ownership of `reason`. */
static knishio_error_t report_unknown(last_unknown_t* last, const knishio_recovery_handle_t* handle, char* reason) {
    knishio_recovery_handle_t* previous = last->handle;
    last->handle = handle ? retain(handle) : NULL;
    knishio_recovery_handle_free(previous);
    knishio_free(last->reason);
    last->reason = reason;
    knishio_log(KNISHIO_LOG_WARN, "Outcome unknown for molecule %s: %s",
                handle ? handle->molecular_hash : "(decided earlier)", reason ? reason : "no reason");
    return KNISHIO_ERROR_OUTCOME_UNKNOWN;
}

knishio_recovery_handle_t* knishio_last_unknown_outcome(void) {
    const last_unknown_t* last = last_unknown();
    return last && last->handle ? retain(last->handle) : NULL;
}

knishio_recovery_handle_t* knishio_last_unexecuted_molecule(void) {
    const last_unknown_t* last = last_unknown();
    return last && last->unexecuted ? retain(last->unexecuted) : NULL;
}

/* Makes `handle`, or nothing for NULL, this thread's last signed molecule that was not accepted. */
static void set_unexecuted(last_unknown_t* last, const knishio_recovery_handle_t* handle) {
    knishio_recovery_handle_t* previous = last->unexecuted;
    last->unexecuted = handle ? retain(handle) : NULL;
    knishio_recovery_handle_free(previous);
}

void knishio_forget_last_unexecuted(void) {
    last_unknown_t* last = last_unknown();
    if (last) {
        set_unexecuted(last, NULL);
    }
}

const char* knishio_last_unknown_outcome_reason(void) {
    const last_unknown_t* last = last_unknown();
    return last ? last->reason : NULL;
}

/* ---------------------------------------------------------------- the positions this process has signed at */

/* One signed molecule. Its one-time key is spent whatever became of it, so the entry stays for the life
 * of the process and no other molecule of the bundle is signed or sent at the position. Entries are
 * shared by all clients: two of them may hold the same secret. */
typedef struct spent {
    char* position;                      /* canonical */
    char* bundle;                        /* or NULL when the molecule names none: then it matches any */
    char* hash;
    knishio_proposal_verdict_t verdict;
    knishio_recovery_handle_t* handle;   /* until the molecule is decided, or NULL */
    struct spent* next;                  /* in its bucket */
    struct spent* next_open;             /* in the list of entries with a handle */
} spent_t;

#define SPENT_INITIAL_BUCKETS 256

static pthread_mutex_t spent_lock = PTHREAD_MUTEX_INITIALIZER;  /* guards everything below */
static spent_t* spent_initial[SPENT_INITIAL_BUCKETS];
static spent_t** spent_buckets = spent_initial;
static size_t spent_bucket_count = SPENT_INITIAL_BUCKETS;       /* a power of two */
static size_t spent_count = 0;
static spent_t* spent_open = NULL;

static void spent_free(spent_t* entry) {
    if (entry) {
        knishio_free(entry->position);
        knishio_free(entry->bundle);
        knishio_free(entry->hash);
        knishio_free(entry);
    }
}

static spent_t* spent_create(const knishio_recovery_handle_t* handle) {
    spent_t* entry = knishio_calloc(1, sizeof(*entry));
    bool ok = entry != NULL;
    if (entry) {
        entry->position = copy_text(handle->position, &ok);
        entry->bundle = copy_text(handle->bundle, &ok);
        entry->hash = copy_text(handle->molecular_hash, &ok);
    }
    if (!ok) {
        spent_free(entry);
        return NULL;
    }
    return entry;
}

/* FNV-1a of the canonical position. */
static size_t spent_bucket(const char* position, size_t count) {
    uint64_t hash = 14695981039346656037ULL;
    for (const char* c = position; *c; c++) {
        hash = (hash ^ (unsigned char)*c) * 1099511628211ULL;
    }
    return (size_t)hash & (count - 1);
}

/* The entry of `handle`'s bundle at its position, or NULL. Call with the lock held. */
static spent_t* spent_find(const knishio_recovery_handle_t* handle) {
    spent_t* entry = spent_buckets[spent_bucket(handle->position, spent_bucket_count)];
    while (entry && (strcmp(entry->position, handle->position) != 0
                     || (entry->bundle && handle->bundle && strcasecmp(entry->bundle, handle->bundle) != 0))) {
        entry = entry->next;
    }
    return entry;
}

/* Keeps chains short. Without memory they get longer, and nothing is lost. */
static void spent_grow(void) {
    const size_t count = spent_bucket_count * 2;
    spent_t** buckets = knishio_calloc(count, sizeof(*buckets));
    if (!buckets) {
        return;
    }
    for (size_t i = 0; i < spent_bucket_count; i++) {
        spent_t* entry = spent_buckets[i];
        while (entry) {
            spent_t* next = entry->next;
            spent_t** bucket = &buckets[spent_bucket(entry->position, count)];
            entry->next = *bucket;
            *bucket = entry;
            entry = next;
        }
    }
    if (spent_buckets != spent_initial) {
        knishio_free(spent_buckets);
    }
    spent_buckets = buckets;
    spent_bucket_count = count;
}

/* Gives the entry this handle, or none for NULL. Call with the lock held. */
static void spent_set_handle(spent_t* entry, const knishio_recovery_handle_t* handle) {
    knishio_recovery_handle_t* previous = entry->handle;
    entry->handle = handle ? retain(handle) : NULL;
    if (entry->handle && !previous) {
        entry->next_open = spent_open;
        spent_open = entry;
    } else if (!entry->handle && previous) {
        spent_t** link = &spent_open;
        while (*link != entry) {
            link = &(*link)->next_open;
        }
        *link = entry->next_open;
        entry->next_open = NULL;
    }
    knishio_recovery_handle_free(previous);
}

size_t knishio_spent_handles(void) {
    size_t count = 0;
    pthread_mutex_lock(&spent_lock);
    for (const spent_t* entry = spent_open; entry; entry = entry->next_open) {
        count++;
    }
    pthread_mutex_unlock(&spent_lock);
    return count;
}

/* Why a position is not signed again: the molecule `hash` holds it. NULL when out of memory. */
static char* describe_spent(const char* hash, knishio_proposal_verdict_t verdict) {
    const char* outcome = "is unresolved";
    switch (verdict) {
        case KNISHIO_PROPOSAL_ACCEPTED:
            outcome = "was accepted, and the validator reports the old position";
            break;
        case KNISHIO_PROPOSAL_REJECTED:
            outcome = "was rejected; resubmit that one if the reason was temporary (the validator was catching up or out "
                      "of storage, or the cell was inactive), otherwise this process cannot use the position again";
            break;
        case KNISHIO_PROPOSAL_REFUSED:
            outcome = "was refused with an HTTP status; resubmit that one";
            break;
        case KNISHIO_PROPOSAL_UNSENT:
            outcome = "was not sent; resubmit that one";
            break;
        case KNISHIO_PROPOSAL_UNKNOWN:
            break;
    }
    static const char format[] = "molecule %s, signed at this position earlier, %s";
    const size_t size = sizeof format + strlen(hash) + strlen(outcome);
    char* text = knishio_malloc(size);
    if (text) {
        (void)snprintf(text, size, format, hash, outcome);
    }
    return text;
}

/* Claims `handle`'s position for its molecule, in one step for all threads and clients. A position held
 * by another molecule, or by any for `signing`, gives KNISHIO_ERROR_OUTCOME_UNKNOWN and names that one.
 * *known, when wanted, is the handle kept for this very molecule, or NULL. */
static knishio_error_t spent_claim(const knishio_recovery_handle_t* handle, bool signing,
                                   knishio_proposal_verdict_t verdict, knishio_recovery_handle_t** known) {
    if (known) {
        *known = NULL;
    }
    if (!handle->position) {
        return KNISHIO_SUCCESS;
    }
    last_unknown_t* last = last_unknown_reserve();
    spent_t* fresh = spent_create(handle);
    if (!last || !fresh) {
        spent_free(fresh);
        return KNISHIO_ERROR_MEMORY;
    }
    fresh->verdict = verdict;

    knishio_recovery_handle_t* holder = NULL;
    char* why = NULL;
    bool held = false;
    pthread_mutex_lock(&spent_lock);
    spent_t* entry = spent_find(handle);
    if (!entry) {
        if (spent_count >= spent_bucket_count) {
            spent_grow();
        }
        spent_t** bucket = &spent_buckets[spent_bucket(fresh->position, spent_bucket_count)];
        fresh->next = *bucket;
        *bucket = fresh;
        fresh = NULL;
        spent_count++;
    } else if (signing || strcmp(entry->hash, handle->molecular_hash) != 0) {
        holder = entry->handle ? retain(entry->handle) : NULL;
        why = describe_spent(entry->hash, entry->verdict);
        held = true;
    } else if (known && entry->handle) {
        *known = retain(entry->handle);
    }
    pthread_mutex_unlock(&spent_lock);
    spent_free(fresh);
    if (!held) {
        return KNISHIO_SUCCESS;
    }
    const knishio_error_t error = report_unknown(last, holder, why);
    knishio_recovery_handle_free(holder);
    return error;
}

/* Takes back the claim of a molecule whose signing failed. */
static void spent_withdraw(const knishio_recovery_handle_t* handle) {
    if (!handle->position) {
        return;
    }
    pthread_mutex_lock(&spent_lock);
    spent_t* entry = spent_find(handle);
    if (entry && !entry->handle && strcmp(entry->hash, handle->molecular_hash) == 0) {
        spent_t** link = &spent_buckets[spent_bucket(entry->position, spent_bucket_count)];
        while (*link != entry) {
            link = &(*link)->next;
        }
        *link = entry->next;
        spent_count--;
    } else {
        entry = NULL;
    }
    pthread_mutex_unlock(&spent_lock);
    spent_free(entry);
}

/* What an entry at `held` becomes with a new verdict. A molecule that may have been executed is not
 * "refused" by a later attempt that was not: an unknown outcome ends only with a decision. */
static knishio_proposal_verdict_t next_verdict(knishio_proposal_verdict_t held, knishio_proposal_verdict_t verdict) {
    const bool executed = verdict != KNISHIO_PROPOSAL_REFUSED && verdict != KNISHIO_PROPOSAL_UNSENT;
    const bool keep = held == KNISHIO_PROPOSAL_ACCEPTED || (held != KNISHIO_PROPOSAL_UNSENT && !executed);
    return keep ? held : verdict;
}

/* Records what became of a claimed molecule. Only the compact entry remains of an accepted one, and the
 * handles of the bundle's rejected ones go with it: its head has moved on. */
static void spent_settle(const knishio_recovery_handle_t* handle, knishio_proposal_verdict_t verdict) {
    if (!handle->position) {
        return;
    }
    pthread_mutex_lock(&spent_lock);
    spent_t* entry = spent_find(handle);
    if (entry && strcmp(entry->hash, handle->molecular_hash) == 0) {
        entry->verdict = next_verdict(entry->verdict, verdict);
        if (entry->verdict != KNISHIO_PROPOSAL_ACCEPTED) {
            spent_set_handle(entry, handle);
        } else {
            for (spent_t* open = spent_open; open;) {
                spent_t* next = open->next_open;
                if (open == entry || (open->verdict == KNISHIO_PROPOSAL_REJECTED && open->bundle && entry->bundle
                                      && strcasecmp(open->bundle, entry->bundle) == 0)) {
                    spent_set_handle(open, NULL);
                }
                open = next;
            }
        }
    }
    pthread_mutex_unlock(&spent_lock);
}

/* Keeps `handle` for an undecided entry that has none, such as one restored from an earlier process. */
static void spent_reopen(const knishio_recovery_handle_t* handle) {
    if (!handle->position) {
        return;
    }
    pthread_mutex_lock(&spent_lock);
    spent_t* entry = spent_find(handle);
    if (entry && !entry->handle && entry->verdict != KNISHIO_PROPOSAL_ACCEPTED
        && strcmp(entry->hash, handle->molecular_hash) == 0) {
        spent_set_handle(entry, handle);
    }
    pthread_mutex_unlock(&spent_lock);
}

/* The unresolved sign-in of `bundle` at the endpoint `uri`, or NULL. */
static knishio_recovery_handle_t* unresolved_sign_in(const char* bundle, const char* uri) {
    knishio_recovery_handle_t* found = NULL;
    pthread_mutex_lock(&spent_lock);
    for (const spent_t* entry = spent_open; !found && entry; entry = entry->next_open) {
        if (entry->handle->is_login && entry->verdict == KNISHIO_PROPOSAL_UNKNOWN
            && strcmp(entry->handle->uri, uri) == 0
            && (!entry->bundle || strcasecmp(entry->bundle, bundle) == 0)) {
            found = retain(entry->handle);
        }
    }
    pthread_mutex_unlock(&spent_lock);
    return found;
}

knishio_error_t knishio_client_sign_molecule(knishio_client_t* client, knishio_molecule_t* molecule,
                                             const char* bundle) {
    if (!client || !molecule) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    knishio_error_t error = molecule->molecular_hash ? KNISHIO_SUCCESS : knishio_molecule_generate_hash(molecule);
    if (error == KNISHIO_SUCCESS) {
        error = knishio_molecule_check_unsigned(molecule);
    }
    knishio_recovery_handle_t* handle = NULL;
    if (error == KNISHIO_SUCCESS) {
        error = handle_prepare(molecule, bundle, client->uri, client->cell_slug, &handle);
    }
    /* The position is claimed before the signature exists, so a concurrent call cannot sign there too. */
    if (error == KNISHIO_SUCCESS) {
        error = spent_claim(handle, true, KNISHIO_PROPOSAL_UNSENT, NULL);
    }
    if (error == KNISHIO_SUCCESS) {
        error = knishio_molecule_sign(molecule, bundle, false, true);
        if (error != KNISHIO_SUCCESS) {
            spent_withdraw(handle);
        } else {
            error = handle_complete(handle, molecule);
            if (error == KNISHIO_SUCCESS) {
                spent_settle(handle, KNISHIO_PROPOSAL_UNSENT);
                last_unknown_t* last = last_unknown_reserve();
                if (last) {
                    set_unexecuted(last, handle);
                }
            }
        }
    }
    knishio_recovery_handle_free(handle);
    return error;
}

knishio_error_t knishio_client_reserve_signed(knishio_client_t* client, const knishio_molecule_t* molecule) {
    const knishio_atom_t* first = signing_atom(molecule);
    if (!first || !first->ots_fragment || !first->ots_fragment[0] || !molecule->molecular_hash) {
        return KNISHIO_SUCCESS;
    }
    knishio_recovery_handle_t* handle = NULL;
    knishio_recovery_handle_t* known = NULL;
    knishio_error_t error = handle_create(molecule, client->uri, client->cell_slug, &handle);
    if (error == KNISHIO_SUCCESS) {
        error = spent_claim(handle, false, KNISHIO_PROPOSAL_UNSENT, &known);
    }
    if (error == KNISHIO_SUCCESS) {
        const knishio_recovery_handle_t* kept = known ? known : handle;
        spent_settle(kept, KNISHIO_PROPOSAL_UNSENT);
        last_unknown_t* last = last_unknown_reserve();
        if (last) {
            set_unexecuted(last, kept);
        }
    }
    knishio_recovery_handle_free(known);
    knishio_recovery_handle_free(handle);
    return error;
}

void knishio_client_compact_position(const char* bundle, const char* position) {
    bool ok = true;
    const knishio_recovery_handle_t key = { .position = canonical_position(position, &ok), .bundle = (char*)bundle };
    if (!key.position) {
        return;  /* the entry stays as it is */
    }
    pthread_mutex_lock(&spent_lock);
    spent_t* entry = spent_find(&key);
    if (entry && entry->verdict != KNISHIO_PROPOSAL_UNKNOWN) {
        spent_set_handle(entry, NULL);
    }
    pthread_mutex_unlock(&spent_lock);
    knishio_free(key.position);
}

/* ---------------------------------------------------------------- sending and classifying */

/* HTTP statuses that refuse a request before it is executed. */
static bool refused_before_execution(long status) {
    return status == 400 || status == 401 || status == 403 || status == 404 || status == 413 || status == 429;
}

/* The error for a request refused with `status`, reported to the global error handler. */
static knishio_error_t report_refusal(long status) {
    const knishio_error_t error = status == 401 || status == 403 ? KNISHIO_ERROR_UNAUTHENTICATED
                                                                 : KNISHIO_ERROR_HTTP_REQUEST;
    char message[96];
    (void)snprintf(message, sizeof message, "The validator refused the request before executing it: HTTP %ld", status);
    knishio_error_context_t* ctx = KNISHIO_ERROR_CREATE(error, message);
    knishio_trigger_error_handler(ctx);
    knishio_error_context_destroy(ctx);
    return error;
}

/* What the reply says about the molecule `hash`. Whatever does not settle it is UNKNOWN. */
static knishio_proposal_verdict_t classify(knishio_error_t error, const knishio_dispatch_t* dispatch,
                                           const knishio_graphql_response_t* response, const char* hash) {
    if (error != KNISHIO_SUCCESS) {
        return dispatch->sent ? KNISHIO_PROPOSAL_UNKNOWN : KNISHIO_PROPOSAL_UNSENT;
    }
    if (refused_before_execution(response->status_code)) {
        return KNISHIO_PROPOSAL_REFUSED;
    }
    if (response->status_code < 200 || response->status_code >= 300 || dispatch->unreadable || !response->data) {
        return KNISHIO_PROPOSAL_UNKNOWN;
    }
    cJSON* root = cJSON_ParseWithOpts(response->data, NULL, true);
    const cJSON* result = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "data"), "ProposeMolecule");
    const char* echoed = text_member(result, "molecularHash");
    const char* status = text_member(result, "status");
    const char* reason = text_member(result, "reason");
    knishio_proposal_verdict_t verdict = KNISHIO_PROPOSAL_UNKNOWN;
    if (echoed && strcmp(echoed, hash) == 0 && status) {
        if (strcmp(status, "accepted") == 0) {
            verdict = KNISHIO_PROPOSAL_ACCEPTED;
        } else if (strcmp(status, "rejected") == 0
                   && !(reason && strncmp(reason, DUPLICATE_REASON, sizeof DUPLICATE_REASON - 1) == 0)) {
            verdict = KNISHIO_PROPOSAL_REJECTED;
        }
    }
    cJSON_Delete(root);
    return verdict;
}

/* Why the outcome is unknown, for the caller; NULL when out of memory. */
static char* describe_unknown(const knishio_graphql_response_t* response, const knishio_dispatch_t* dispatch) {
    if (!response) {
        return knishio_strdup("the validator sent no complete reply");
    }
    if (response->status_code < 200 || response->status_code >= 300) {
        char text[32];
        (void)snprintf(text, sizeof text, "HTTP %ld", response->status_code);
        return knishio_strdup(text);
    }
    if (dispatch->unreadable) {
        return knishio_strdup("the encrypted reply could not be decrypted");
    }
    return knishio_strdup(response->errors ? response->errors : "the reply does not state the outcome");
}

/* Sends the molecule in `handle`, whose position is claimed, once, through `client` or else `gql`. */
static knishio_error_t send_molecule(
    knishio_client_t* client,
    knishio_graphql_client_t* gql,
    const knishio_recovery_handle_t* handle,
    const char* operation_name,
    const char* mutation,
    bool requires_auth,
    knishio_proposal_verdict_t* verdict,
    knishio_graphql_response_t** response
) {
    static const char format[] = "{\"molecule\":%s}";
    *response = NULL;
    *verdict = KNISHIO_PROPOSAL_UNSENT;

    if (!handle->molecule) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    char digest[KNISHIO_RECOVERY_HEX_LENGTH + 1];
    last_unknown_t* last = last_unknown_reserve();
    const size_t size = sizeof format + strlen(handle->molecule);
    char* variables = knishio_malloc(size);
    if (!last || !variables || !knishio_recovery_digest(handle->molecular_hash, handle->secret, digest)) {
        knishio_free(variables);
        return KNISHIO_ERROR_MEMORY;
    }
    (void)snprintf(variables, size, format, handle->molecule);

    const knishio_graphql_operation_t operation = {
        .name = operation_name,
        .query = mutation,
        .variables_json = variables,
        .requires_auth = requires_auth,
        .is_mutation = true
    };
    knishio_dispatch_t dispatch = {.recovery_digest = digest};
    knishio_graphql_response_t* reply = NULL;
    knishio_error_t error = client
        ? knishio_client_execute_dispatch(client, &operation, &dispatch, &reply)
        : knishio_graphql_execute_dispatch(gql, &operation, true, &dispatch, &reply);
    knishio_free(variables);

    *verdict = classify(error, &dispatch, reply, handle->molecular_hash);
    const bool open = *verdict != KNISHIO_PROPOSAL_ACCEPTED && *verdict != KNISHIO_PROPOSAL_UNKNOWN;
    set_unexecuted(last, open ? handle : NULL);
    spent_settle(handle, *verdict);
    if (*verdict == KNISHIO_PROPOSAL_UNKNOWN) {
        error = report_unknown(last, handle, describe_unknown(reply, &dispatch));
    } else if (*verdict == KNISHIO_PROPOSAL_REFUSED) {
        error = report_refusal(reply->status_code);
    }
    if (error == KNISHIO_SUCCESS) {
        reply->success = *verdict == KNISHIO_PROPOSAL_ACCEPTED;
    } else {
        knishio_graphql_response_free(reply);
        reply = NULL;
    }
    *response = reply;
    return error;
}

/* The handle to send `molecule` to `uri` with, its position claimed: the one kept for it, or a new one. */
static knishio_error_t handle_for(const knishio_molecule_t* molecule, const char* uri, const char* cell_slug,
                                  knishio_recovery_handle_t** out) {
    knishio_recovery_handle_t* known = NULL;
    knishio_error_t error = handle_create(molecule, uri, cell_slug, out);
    if (error == KNISHIO_SUCCESS) {
        error = spent_claim(*out, false, KNISHIO_PROPOSAL_UNSENT, &known);
    }
    if (known && strcmp(known->uri, uri) != 0) {
        knishio_recovery_handle_free(known);  /* a receipt of another endpoint */
        known = NULL;
    }
    if (error != KNISHIO_SUCCESS || known) {
        knishio_recovery_handle_free(*out);
        *out = known;
    }
    return error;
}

knishio_error_t knishio_client_propose_signed(
    knishio_client_t* client,
    const knishio_molecule_t* molecule,
    const char* operation_name,
    const char* mutation,
    bool requires_auth,
    knishio_proposal_verdict_t* verdict,
    knishio_graphql_response_t** response
) {
    if (!client || !molecule || !operation_name || !mutation || !response) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *response = NULL;
    knishio_proposal_verdict_t unused = KNISHIO_PROPOSAL_UNSENT;
    if (!verdict) {
        verdict = &unused;
    }
    *verdict = KNISHIO_PROPOSAL_UNSENT;
    if (!molecule->molecular_hash || !molecule->molecular_hash[0]) {
        return KNISHIO_ERROR_MOLECULAR_HASH_MISSING;
    }

    /* A molecule the caller signed: never another one at a position already used. The one that used
     * it goes out again with its first receipt. */
    knishio_recovery_handle_t* handle = NULL;
    knishio_error_t error = handle_for(molecule, client->uri, client->cell_slug, &handle);
    if (error == KNISHIO_SUCCESS) {
        error = send_molecule(client, NULL, handle, operation_name, mutation, requires_auth, verdict, response);
    }
    knishio_recovery_handle_free(handle);
    return error;
}

knishio_error_t knishio_graphql_propose_molecule(
    knishio_graphql_client_t* client,
    const knishio_molecule_t* molecule,
    knishio_proposal_result_t** result
) {
    if (!client || !molecule || !result) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *result = NULL;
    if (!molecule->molecular_hash || !molecule->molecular_hash[0]) {
        return KNISHIO_ERROR_MOLECULAR_HASH_MISSING;
    }

    knishio_recovery_handle_t* handle = NULL;
    knishio_graphql_response_t* response = NULL;
    knishio_proposal_verdict_t verdict = KNISHIO_PROPOSAL_UNSENT;
    knishio_proposal_result_t* proposal = NULL;
    knishio_error_t error = knishio_proposal_result_create(&proposal);
    if (error == KNISHIO_SUCCESS) {
        error = handle_for(molecule, client->endpoint_url, client->cell_slug, &handle);
    }
    if (error == KNISHIO_SUCCESS) {
        error = send_molecule(NULL, client, handle, "ProposeMolecule", PROPOSE_MUTATION, false, &verdict, &response);
    }
    if (error == KNISHIO_SUCCESS) {
        proposal->success = response->success;
        proposal->status_code = response->status_code;
        proposal->molecular_hash = response->molecular_hash;
        proposal->response_json = response->data;
        response->molecular_hash = NULL;
        response->data = NULL;
        *result = proposal;
        proposal = NULL;
    }
    knishio_graphql_response_free(response);
    knishio_recovery_handle_free(handle);
    knishio_proposal_result_free(proposal);
    return error;
}

/* ---------------------------------------------------------------- recovery */

/* The status `operation` reports for `hash` in data.<field>; UNKNOWN for null, errors, an old
 * validator that does not know the field, or any failure. *reason is set only with a status. */
static knishio_molecule_status_t ask_status(knishio_client_t* client, const knishio_graphql_operation_t* operation,
                                            bool plaintext, const char* field, const char* hash, char** reason) {
    knishio_dispatch_t dispatch = {.plaintext = plaintext};
    knishio_graphql_response_t* response = NULL;
    knishio_molecule_status_t status = KNISHIO_MOLECULE_STATUS_UNKNOWN;
    if (knishio_client_execute_dispatch(client, operation, &dispatch, &response) == KNISHIO_SUCCESS
        && response->success && response->data && !dispatch.unreadable) {
        cJSON* root = cJSON_ParseWithOpts(response->data, NULL, true);
        const cJSON* result = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "data"), field);
        const char* echoed = text_member(result, "molecularHash");
        const char* text = text_member(result, "status");
        if (echoed && text && strcmp(echoed, hash) == 0) {
            if (strcmp(text, "accepted") == 0) {
                status = KNISHIO_MOLECULE_STATUS_ACCEPTED;
            } else if (strcmp(text, "rejected") == 0) {
                status = KNISHIO_MOLECULE_STATUS_REJECTED;
            } else if (strcmp(text, "pending") == 0) {
                status = KNISHIO_MOLECULE_STATUS_PENDING;
            }
        }
        const char* why = text_member(result, "reason");
        if (status != KNISHIO_MOLECULE_STATUS_UNKNOWN && why) {
            *reason = knishio_strdup(why);
        }
        cJSON_Delete(root);
    }
    knishio_graphql_response_free(response);
    return status;
}

/* Claims the position of a handle that may come from an earlier process, its outcome unknown. */
static knishio_error_t claim_restored(const knishio_recovery_handle_t* handle) {
    knishio_recovery_handle_t* known = NULL;
    const knishio_error_t error = spent_claim(handle, false, KNISHIO_PROPOSAL_UNKNOWN, &known);
    if (error == KNISHIO_SUCCESS && !known) {
        spent_reopen(handle);
    }
    knishio_recovery_handle_free(known);
    return error;
}

/* {"k1":v1[,"k2":v2]} */
static char* string_variables(const char* k1, const char* v1, const char* k2, const char* v2) {
    cJSON* vars = cJSON_CreateObject();
    const bool built = vars && cJSON_AddStringToObject(vars, k1, v1) && (!k2 || cJSON_AddStringToObject(vars, k2, v2));
    char* text = built ? cJSON_PrintUnformatted(vars) : NULL;
    cJSON_Delete(vars);
    return text;
}

knishio_error_t knishio_client_resolve_outcome(
    knishio_client_t* client,
    const knishio_recovery_handle_t* handle,
    knishio_molecule_status_t* status,
    char** reason
) {
    if (reason) {
        *reason = NULL;
    }
    if (!client || !handle || !status || !client->uri || strcmp(client->uri, handle->uri) != 0) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    *status = KNISHIO_MOLECULE_STATUS_UNKNOWN;

    /* Also for a handle from an earlier process: its position is spent here too. */
    const knishio_error_t claimed = claim_restored(handle);
    if (claimed != KNISHIO_SUCCESS && claimed != KNISHIO_ERROR_OUTCOME_UNKNOWN) {
        return claimed;
    }
    const char* hash = handle->molecular_hash;
    char* recover_variables = string_variables("molecularHash", hash, "recoverySecret", handle->secret);
    char* status_variables = string_variables("hash", hash, NULL, NULL);
    if (!recover_variables || !status_variables) {
        cJSON_free(recover_variables);
        cJSON_free(status_variables);
        return KNISHIO_ERROR_MEMORY;
    }

    /* The recovery is public, so without a usable encrypted session it may go out in plaintext,
     * but only where nobody can read the secret on the way. */
    const bool encrypted = client->cipher_enabled && client->cipher_wallet && client->cipher_server_pubkey
        && client->cipher_server_pubkey[0];
    const bool protected_channel = knishio_http_url_is_protected(client->uri);
    const knishio_graphql_operation_t recover = {
        .name = "RecoverMolecule",
        .query = RECOVER_MUTATION,
        .variables_json = recover_variables,
        .requires_auth = false,
        .is_mutation = true
    };
    char* why = NULL;
    if (encrypted) {
        *status = ask_status(client, &recover, false, "RecoverMolecule", hash, &why);
    }
    if (*status == KNISHIO_MOLECULE_STATUS_UNKNOWN && protected_channel) {
        *status = ask_status(client, &recover, true, "RecoverMolecule", hash, &why);
    }
    if (*status == KNISHIO_MOLECULE_STATUS_UNKNOWN && client->auth_token) {
        const knishio_graphql_operation_t query = {
            .name = "moleculeStatus",
            .query = STATUS_QUERY,
            .variables_json = status_variables,
            .requires_auth = true,
            .is_mutation = false
        };
        *status = ask_status(client, &query, false, "moleculeStatus", hash, &why);
    }
    knishio_secure_free(recover_variables, strlen(recover_variables));
    cJSON_free(status_variables);

    if (*status == KNISHIO_MOLECULE_STATUS_UNKNOWN && !encrypted && !protected_channel) {
        why = knishio_strdup("the recovery secret is sent only over https, to a loopback host or encrypted");
    }
    if (*status != KNISHIO_MOLECULE_STATUS_UNKNOWN) {
        spent_settle(handle, *status == KNISHIO_MOLECULE_STATUS_ACCEPTED ? KNISHIO_PROPOSAL_ACCEPTED
                             : *status == KNISHIO_MOLECULE_STATUS_REJECTED ? KNISHIO_PROPOSAL_REJECTED
                                                                           : KNISHIO_PROPOSAL_UNKNOWN);
    }
    if (reason) {
        *reason = why;
    } else {
        knishio_free(why);
    }
    return KNISHIO_SUCCESS;
}

/* A session for sending `handle`'s molecule, on a client whose own is missing or expired. */
static knishio_error_t sign_in_for(knishio_client_t* client, const knishio_recovery_handle_t* handle) {
    char* secret = NULL;
    size_t secret_len = 0;
    char* bundle = NULL;
    knishio_error_t error = knishio_client_retrieve_secret(client, &secret, &secret_len) == KNISHIO_SUCCESS
        ? KNISHIO_SUCCESS : KNISHIO_ERROR_AUTH;
    if (error == KNISHIO_SUCCESS && !knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        error = KNISHIO_ERROR_CRYPTO;
    }
    if (error == KNISHIO_SUCCESS && handle->bundle && strcmp(handle->bundle, bundle) != 0) {
        error = KNISHIO_ERROR_AUTH;
    }
    /* The caller did not ask for this sign-in, so it must not compete with an unresolved one. */
    knishio_recovery_handle_t* sign_in = error == KNISHIO_SUCCESS ? unresolved_sign_in(bundle, client->uri) : NULL;
    if (sign_in) {
        last_unknown_t* last = last_unknown_reserve();
        error = last ? report_unknown(last, sign_in, knishio_strdup("an earlier sign-in of this identity is unresolved"))
                     : KNISHIO_ERROR_MEMORY;
        knishio_recovery_handle_free(sign_in);
    }
    if (error == KNISHIO_SUCCESS) {
        error = knishio_client_sign_in_unproven(client, secret, client->cipher_enabled);
    }
    knishio_free(bundle);
    if (secret) {
        knishio_secure_free(secret, secret_len);
    }
    return error;
}

/* Forgets the client's session with its transport keys, so that the next operation signs in. */
static void drop_session(knishio_client_t* client) {
    (void)knishio_client_clear_auth(client);
    knishio_free(client->cipher_server_pubkey);
    client->cipher_server_pubkey = NULL;
    knishio_wallet_free(client->cipher_wallet);
    client->cipher_wallet = NULL;
}

knishio_error_t knishio_client_resubmit(
    knishio_client_t* client,
    const knishio_recovery_handle_t* handle,
    knishio_graphql_response_t** response
) {
    if (response) {
        *response = NULL;
    }
    if (!client || !handle || !response || !client->uri || strcmp(client->uri, handle->uri) != 0) {
        return KNISHIO_ERROR_INVALID_ARGS;
    }
    last_unknown_t* last = last_unknown_reserve();
    if (!last) {
        return KNISHIO_ERROR_MEMORY;
    }
    knishio_error_t error = claim_restored(handle);
    if (error != KNISHIO_SUCCESS) {
        return error;
    }
    const bool borrowed = !handle->is_login && knishio_auth_token_is_expired(client->auth_token);
    error = borrowed ? sign_in_for(client, handle) : KNISHIO_SUCCESS;
    if (error != KNISHIO_SUCCESS) {
        set_unexecuted(last, handle);  /* the molecule the caller asked for, not the sign-in */
        return error;
    }
    knishio_proposal_verdict_t verdict = KNISHIO_PROPOSAL_UNSENT;
    error = send_molecule(client, NULL, handle, "ProposeMolecule", PROPOSE_MUTATION, !handle->is_login, &verdict,
                          response);
    if (borrowed) {
        drop_session(client);
    }
    return error;
}
