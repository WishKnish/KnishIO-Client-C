#ifndef KNISHIO_HTTP_INTERNAL_H
#define KNISHIO_HTTP_INTERNAL_H

/**
 * @file http_internal.h
 * @brief HTTP details shared between the HTTP, GraphQL and proposal modules (not public API)
 */

#include "knishio/http.h"
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief knishio_http_post for a request that must not reach the server twice
 *
 * libcurl sends a request again when a reused connection closes without a reply. For a query that
 * is welcome; here the second transmission is refused and the request fails instead. Connections
 * are still reused, and redirects are not followed.
 *
 * @param sent Output: false only when no byte of `data` was handed to the connection
 */
knishio_error_t knishio_http_post_once(
    knishio_http_client_t* client,
    const char* path,
    const char* data,
    const char* content_type,
    bool* sent,
    knishio_http_response_t** response
);

/** @brief True for an https URL and for a loopback host (localhost, 127.0.0.0/8, ::1) */
bool knishio_http_url_is_protected(const char* url);

#ifdef __cplusplus
}
#endif

#endif /* KNISHIO_HTTP_INTERNAL_H */
