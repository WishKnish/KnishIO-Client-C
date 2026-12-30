#ifndef KNISHIO_OPERATIONS_RECOVERY_H
#define KNISHIO_OPERATIONS_RECOVERY_H

/**
 * @file operations/recovery.h
 * @brief Finding out what became of a molecule whose reply was lost
 *
 * Every signed molecule is sent once. When the reply does not say what the validator decided (the
 * connection was lost, a timeout, HTTP 5xx, an unreadable reply), the call returns
 * KNISHIO_ERROR_OUTCOME_UNKNOWN: the molecule may have been accepted. Do not build a replacement.
 * Instead:
 *
 *   1. take the recovery handle with knishio_last_unknown_outcome() on the same thread, and store
 *      its serialized form if the process may end;
 *   2. ask with knishio_client_resolve_outcome() until the answer is accepted or rejected;
 *   3. if the validator does not know the molecule, send the identical one again with
 *      knishio_client_resubmit().
 *
 * After a lost sign-in, resolve it first and sign in again once it is accepted: a recovery never
 * returns a token.
 *
 * A signature uses up the one-time key of its position, whatever happens to the molecule afterwards.
 * Every position a client signs at, and every one of a molecule submitted through a client, is therefore
 * remembered for as long as the process runs, by signing bundle and position, for all clients and threads
 * together. An operation that would sign a second molecule there signs and sends nothing. It returns
 * KNISHIO_ERROR_OUTCOME_UNKNOWN, and knishio_last_unknown_outcome_reason() names the earlier molecule and
 * what became of it: unresolved, refused with an HTTP status, not sent (refused connection, DNS, TLS,
 * encryption, a failed check), rejected, or accepted while the validator still reports the old position.
 * An operation that fails before it signs uses up nothing.
 *
 * Writing continues by itself once the validator reports a new position, which it does after an
 * acceptance and after an ordinary rejection. Otherwise take the handle with
 * knishio_last_unexecuted_molecule() and send the identical molecule with knishio_client_resubmit(). For
 * a rejection that helps only when its reason was temporary (the validator was catching up or out of
 * storage, or the cell was inactive); if not, this process cannot use the position again.
 *
 * Out of scope: other processes, a restart, and molecules signed with knishio_molecule_sign() until they
 * are submitted through a client. A program that ends before a molecule is settled must store its handle,
 * and pass it to knishio_client_resolve_outcome() or knishio_client_resubmit() after a restart, before it
 * writes anything else.
 */

#include "knishio/error/context.h"
#include "knishio/molecule.h"
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct knishio_client knishio_client_t;
typedef struct knishio_graphql_response knishio_graphql_response_t;

/**
 * @brief One signed molecule and the secret that recovers its outcome
 *
 * Opaque and immutable. It holds the exact signed molecule and a recovery secret: keep it, and its
 * serialized form, as private as a session token, and never log it.
 */
typedef struct knishio_recovery_handle knishio_recovery_handle_t;

/**
 * @brief Handle of the molecule the last KNISHIO_ERROR_OUTCOME_UNKNOWN on this thread is about
 *
 * That is the molecule just sent, or the earlier one that used the position. NULL when that earlier one
 * was accepted, or rejected and followed by an accepted one: its handle is not kept.
 *
 * It outlives the client, so it is also there after knishio_client_init_authenticated() failed.
 * Later successful calls do not clear it: read it only right after that error.
 *
 * @return Handle (free with knishio_recovery_handle_free), or NULL when there was none
 */
knishio_recovery_handle_t* knishio_last_unknown_outcome(void);

/**
 * @brief Handle of the molecule just signed but not accepted, on this thread
 *
 * For an operation that signed a molecule and then returned another error than
 * KNISHIO_ERROR_OUTCOME_UNKNOWN, or a result without success: the validator refused it with an HTTP
 * status (KNISHIO_ERROR_UNAUTHENTICATED for 401 and 403, KNISHIO_ERROR_HTTP_REQUEST for 400, 404, 413 and
 * 429), the ledger rejected it, or it could not be sent (for example KNISHIO_ERROR_NETWORK). Send the
 * identical one with knishio_client_resubmit(). The next request clears it, so read it right after the
 * operation. It outlives the client.
 *
 * @return Handle (free with knishio_recovery_handle_free), or NULL when nothing was signed
 */
knishio_recovery_handle_t* knishio_last_unexecuted_molecule(void);

/**
 * @brief Why, e.g. "HTTP 503", the reply's GraphQL errors, or what became of the earlier molecule
 * @return Text valid until the next KNISHIO_ERROR_OUTCOME_UNKNOWN on this thread (do not free), or NULL
 */
const char* knishio_last_unknown_outcome_reason(void);

/** @brief The molecule's hash, computed before it was sent (do not free); NULL for a NULL handle */
const char* knishio_recovery_handle_get_molecular_hash(const knishio_recovery_handle_t* handle);

/** @brief GraphQL endpoint the molecule was sent to (do not free); NULL for a NULL handle */
const char* knishio_recovery_handle_get_uri(const knishio_recovery_handle_t* handle);

/** @brief Cell the molecule was sent to (do not free), or NULL for none */
const char* knishio_recovery_handle_get_cell_slug(const knishio_recovery_handle_t* handle);

/**
 * @brief Write the handle as JSON {molecularHash, recoverySecret, uri, cellSlug, molecule}
 *
 * The text contains the recovery secret; store it where you store other credentials.
 *
 * @param handle Handle
 * @param json Output text (free with knishio_free)
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_INVALID_ARGS or KNISHIO_ERROR_MEMORY
 */
knishio_error_t knishio_recovery_handle_serialize(const knishio_recovery_handle_t* handle, char** json);

/**
 * @brief Read a handle written by knishio_recovery_handle_serialize()
 * @param json Text
 * @param handle Output handle (free with knishio_recovery_handle_free)
 * @return KNISHIO_SUCCESS, KNISHIO_ERROR_INVALID_JSON for text that is not a complete handle,
 *         KNISHIO_ERROR_INVALID_ARGS or KNISHIO_ERROR_MEMORY
 */
knishio_error_t knishio_recovery_handle_deserialize(const char* json, knishio_recovery_handle_t** handle);

/** @brief Release a handle (NULL is ignored) */
void knishio_recovery_handle_free(knishio_recovery_handle_t* handle);

/**
 * @brief Ask the validator what became of the molecule
 *
 * Asks it to finish the admitted molecule and report its status, authenticated by the recovery
 * secret alone, so it works after the session expired and without one. When the validator does not
 * offer that or does not know the molecule, and the client has a session, its status query is
 * tried. Nothing is signed or submitted, and the client is not signed in.
 *
 * The secret leaves the client only over https, to a loopback host or inside the encrypted
 * transport; otherwise that step is skipped and *reason says so.
 *
 * ACCEPTED and REJECTED are final; the next write signs at the position the validator then reports.
 * PENDING: ask again later. UNKNOWN: this validator could not tell, which is not a rejection.
 *
 * @param client Client of the endpoint in the handle; it need not be signed in
 * @param handle Handle
 * @param status Output: KNISHIO_MOLECULE_STATUS_ACCEPTED, _REJECTED, _PENDING or _UNKNOWN
 * @param reason Output reason, NULL when there is none (free with knishio_free); may be NULL
 * @return KNISHIO_SUCCESS with *status set, KNISHIO_ERROR_INVALID_ARGS (also when the client's
 *         endpoint is not the handle's) or KNISHIO_ERROR_MEMORY
 */
knishio_error_t knishio_client_resolve_outcome(
    knishio_client_t* client,
    const knishio_recovery_handle_t* handle,
    knishio_molecule_status_t* status,
    char** reason
);

/**
 * @brief Send the identical signed molecule once more
 *
 * Safe to call while the first attempt may still be decided: the bytes, the hash and the recovery
 * receipt are the same, so the validator stores the molecule at most once.
 *
 * Every molecule except a sign-in needs a session. When the client has none, or it expired, this
 * first signs in from a fresh AUTH wallet (never from the ContinuID position, whose one-time key
 * the lost molecule already used), sends the molecule, and drops that session again: sign in
 * normally afterwards. If the sign-in fails, its error is returned and the molecule is not sent; if
 * its reply is lost, knishio_last_unknown_outcome() is the sign-in, and it must be resolved before
 * this is called again. When the validator refuses a session the client believes is alive
 * (KNISHIO_ERROR_UNAUTHENTICATED), call knishio_client_clear_auth() and then this again. An
 * accepted sign-in handle does not sign this client in; sign in again.
 *
 * No other molecule is signed at its position in this process, whatever the answer. An outcome that was
 * unknown stays unknown until the validator accepts or rejects the molecule. When another molecule holds
 * the position here, nothing is sent and KNISHIO_ERROR_OUTCOME_UNKNOWN names that one.
 *
 * @param client Client of the endpoint in the handle; without a session it needs the secret of the
 *        molecule's identity (KNISHIO_ERROR_AUTH otherwise)
 * @param handle Handle
 * @param response Output reply (free with knishio_graphql_response_free): accepted when
 *        response->success is true, otherwise rejected (see response->errors)
 * @return KNISHIO_SUCCESS with a reply, KNISHIO_ERROR_OUTCOME_UNKNOWN when it is unknown again,
 *         KNISHIO_ERROR_INVALID_ARGS (also when the client's endpoint is not the handle's), or the
 *         error that kept the molecule from being sent
 */
knishio_error_t knishio_client_resubmit(
    knishio_client_t* client,
    const knishio_recovery_handle_t* handle,
    knishio_graphql_response_t** response
);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_OPERATIONS_RECOVERY_H */
