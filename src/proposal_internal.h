#ifndef KNISHIO_PROPOSAL_INTERNAL_H
#define KNISHIO_PROPOSAL_INTERNAL_H

/**
 * @file proposal_internal.h
 * @brief Sending a signed molecule once and saying what became of it (not public API)
 */

#include "knishio/graphql.h"
#include "knishio/molecule.h"
#include "knishio/operations/recovery.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct knishio_client knishio_client_t;

/** What the validator decided about a proposed molecule, as far as the reply tells. */
typedef enum {
    KNISHIO_PROPOSAL_ACCEPTED,
    KNISHIO_PROPOSAL_REJECTED,  /**< a definitive rejection of this molecule */
    KNISHIO_PROPOSAL_REFUSED,   /**< refused with an HTTP status before the validator executed it */
    KNISHIO_PROPOSAL_UNSENT,    /**< signed, but never sent */
    KNISHIO_PROPOSAL_UNKNOWN    /**< sent, and the reply does not settle it */
} knishio_proposal_verdict_t;

/** @brief Forget knishio_last_unexecuted_molecule(): a new operation starts */
void knishio_forget_last_unexecuted(void);

/** @brief Recovery handles this process keeps for undecided molecules; used by tests only */
size_t knishio_spent_handles(void);

/** Hex characters of a recovery secret and of its digest. */
#define KNISHIO_RECOVERY_HEX_LENGTH 64

/**
 * @brief SHAKE256("knishio-recovery:v1:" + hash + ":" + secret, 256 bits), lowercase hex
 *
 * The only part of the receipt sent with the molecule.
 */
bool knishio_recovery_digest(const char* molecular_hash, const char* secret,
                             char digest[KNISHIO_RECOVERY_HEX_LENGTH + 1]);

/**
 * @brief knishio_molecule_sign, unless this process has signed another molecule of the bundle at the
 *        same position: then nothing is signed and KNISHIO_ERROR_OUTCOME_UNKNOWN names that molecule
 *
 * A molecule that breaks a rule of the SDK's own check is refused with that error, unsigned. The
 * position is claimed before the signature is made, in one step for all threads and clients, and stays
 * claimed for the life of the process unless the signing itself fails.
 * knishio_last_unexecuted_molecule() is this molecule until the validator accepts it.
 */
knishio_error_t knishio_client_sign_molecule(knishio_client_t* client, knishio_molecule_t* molecule,
                                             const char* bundle);

/** @brief knishio_molecule_check() without the signature, for a molecule that is about to be signed */
knishio_error_t knishio_molecule_check_unsigned(const knishio_molecule_t* molecule);

/** @brief Record the position of a molecule the caller signed and submitted, unless that is known */
knishio_error_t knishio_client_reserve_signed(knishio_client_t* client, const knishio_molecule_t* molecule);

/**
 * @brief Keep only the compact entry of a random position nobody gets again, so that repeated sign-ins
 *        do not pile up their molecules; an unknown outcome keeps its handle
 */
void knishio_client_compact_position(const char* bundle, const char* position);

/**
 * @brief Sign in from a fresh AUTH wallet at a random position, without reading the ContinuID head
 *
 * The session is bound to the bundle but not proven. Any outcome but an issued token is an error.
 */
knishio_error_t knishio_client_sign_in_unproven(knishio_client_t* client, const char* secret, bool encrypt);

/**
 * @brief Send a signed molecule once and classify the reply
 *
 * KNISHIO_SUCCESS returns the reply: response->success is true exactly when the molecule was
 * accepted. KNISHIO_ERROR_OUTCOME_UNKNOWN returns none and sets knishio_last_unknown_outcome(). Any
 * other error: the molecule was not sent, or refused with an HTTP status before it was executed; both
 * set knishio_last_unexecuted_molecule(). Its position is recorded as spent in every case.
 *
 * @param verdict Output verdict; may be NULL
 */
knishio_error_t knishio_client_propose_signed(
    knishio_client_t* client,
    const knishio_molecule_t* molecule,
    const char* operation_name,
    const char* mutation,
    bool requires_auth,
    knishio_proposal_verdict_t* verdict,
    knishio_graphql_response_t** response
);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_PROPOSAL_INTERNAL_H */
