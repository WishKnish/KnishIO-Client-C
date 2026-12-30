#ifndef KNISHIO_GRAPHQL_INTERNAL_H
#define KNISHIO_GRAPHQL_INTERNAL_H

/**
 * @file graphql_internal.h
 * @brief Internal GraphQL response parsing shared between the GraphQL and client modules
 *
 * Not part of the public API.
 */

#include "knishio/graphql.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How one operation is sent, and how far it got. */
typedef struct {
    const char* recovery_digest;  /**< extensions.knishioRecovery of the request, or NULL */
    bool plaintext;               /**< skip CipherHash on an encrypted client */
    bool sent;                    /**< Output: the request may have reached the server */
    bool unreadable;              /**< Output: the reply to an encrypted request did not decrypt */
} knishio_dispatch_t;

/**
 * @brief knishio_graphql_execute with the details of `dispatch`
 *
 * A mutation, or an operation with `once` set (the CipherHash envelope of one), is transmitted at
 * most once and its bodies are not logged.
 */
knishio_error_t knishio_graphql_execute_dispatch(
    knishio_graphql_client_t* client,
    const knishio_graphql_operation_t* operation,
    bool once,
    knishio_dispatch_t* dispatch,
    knishio_graphql_response_t** response
);

typedef struct knishio_client knishio_client_t;

/** @brief knishio_client_execute_graphql with the details of `dispatch` */
knishio_error_t knishio_client_execute_dispatch(
    knishio_client_t* client,
    const knishio_graphql_operation_t* operation,
    knishio_dispatch_t* dispatch,
    knishio_graphql_response_t** response
);

/**
 * @brief (Re)derive a response from a GraphQL reply body
 *
 * Replaces resp->data with a copy of `body`, clears resp->errors and resp->molecular_hash, sets
 * resp->success from resp->status_code (2xx), then extracts the reply's GraphQL errors (which make
 * it a failure) and, for a mutation, data.ProposeMolecule.molecularHash. The client calls it a
 * second time with the decrypted reply of a CipherHash request, whose envelope carries neither.
 *
 * @param resp Response to update (status_code already set)
 * @param body Reply body JSON, or NULL for an empty reply
 * @param is_mutation Whether the operation that produced the reply is a mutation
 */
void knishio_graphql_response_apply_body(knishio_graphql_response_t* resp, const char* body,
                                         bool is_mutation);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_GRAPHQL_INTERNAL_H */
