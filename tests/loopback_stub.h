/**
 * @file loopback_stub.h
 * @brief A GraphQL endpoint on 127.0.0.1 whose replies, and failures, a test scripts per request.
 *
 * One thread serves keep-alive HTTP/1.1 connections. The test's handler sees each request body and
 * answers with a status and body, drops the connection without a reply, cuts the reply short, or
 * leaves the client waiting. Every received request is recorded with its connection number.
 */
#ifndef KNISHIO_TESTS_LOOPBACK_STUB_H
#define KNISHIO_TESTS_LOOPBACK_STUB_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "echo_hash.h"

#define STUB_MAX_REQUESTS 128
#define STUB_MAX_CONNECTIONS 16

typedef enum {
    STUB_ANSWER,    /* status + body */
    STUB_DROP,      /* close the connection, no reply */
    STUB_STALL,     /* keep the connection open, no reply */
    STUB_TRUNCATE   /* half of the announced body, then close */
} stub_action_t;

typedef struct {
    stub_action_t action;
    int status;
    char *body;          /* malloc'd; NULL is an empty body */
    const char *header;  /* one extra header line with its CRLF, or NULL */
} stub_reply_t;

typedef struct {
    char *body;
    int connection;      /* 1 for the first accepted connection */
    bool has_auth;       /* carried X-Auth-Token */
} stub_request_t;

typedef struct loopback_stub {
    int listen_fd;
    unsigned short port;
    pthread_t thread;
    pthread_mutex_t lock;
    atomic_bool stop;
    atomic_bool close_each;  /* one connection per request */
    bool has_auth;       /* the request the handler is answering carried X-Auth-Token */
    int accepted;
    stub_reply_t (*handler)(struct loopback_stub *stub, const char *body);
    void *ctx;
    stub_request_t requests[STUB_MAX_REQUESTS];
    size_t request_count;
} loopback_stub_t;

static inline stub_reply_t stub_answer(int status, const char *body) {
    stub_reply_t reply = { STUB_ANSWER, status, body ? strdup(body) : NULL, NULL };
    return reply;
}

static inline stub_reply_t stub_fault(stub_action_t action) {
    stub_reply_t reply = { action, 200, action == STUB_TRUNCATE ? strdup("{\"data\":{\"ProposeMolecule\":{}}}") : NULL, NULL };
    return reply;
}

static inline void stub_send(int fd, const char *data, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, data, len, 0);
        if (n <= 0) return;  /* the client is gone; the next poll closes the connection */
        data += n;
        len -= (size_t)n;
    }
}

/* One request (headers + Content-Length body): its malloc'd body, or NULL on EOF or a bad request. */
static inline char *stub_read_body(int fd, bool *has_auth) {
    char head[16384];
    size_t len = 0;
    char *end = NULL;
    while (!end) {
        if (len == sizeof head - 1) return NULL;
        ssize_t n = recv(fd, head + len, sizeof head - 1 - len, 0);
        if (n <= 0) return NULL;
        len += (size_t)n;
        head[len] = '\0';
        end = strstr(head, "\r\n\r\n");
    }
    size_t body_len = 0;
    bool expect_continue = false;
    *has_auth = false;
    for (char *line = head; line < end; line = strstr(line, "\r\n") + 2) {
        if (strncasecmp(line, "Content-Length:", 15) == 0) body_len = strtoul(line + 15, NULL, 10);
        if (strncasecmp(line, "Expect: 100-continue", 20) == 0) expect_continue = true;
        if (strncasecmp(line, "X-Auth-Token:", 13) == 0) *has_auth = true;
    }
    char *body = malloc(body_len + 1);
    if (!body) return NULL;
    size_t have = len - (size_t)(end + 4 - head);
    if (have > body_len) have = body_len;
    memcpy(body, end + 4, have);
    if (expect_continue && have == 0) stub_send(fd, "HTTP/1.1 100 Continue\r\n\r\n", 25);
    while (have < body_len) {
        ssize_t n = recv(fd, body + have, body_len - have, 0);
        if (n <= 0) {
            free(body);
            return NULL;
        }
        have += (size_t)n;
    }
    body[body_len] = '\0';
    return body;
}

/* Serves one request; false when the connection must be closed. */
static inline bool stub_serve_one(loopback_stub_t *s, int fd, int connection) {
    bool has_auth = false;
    char *body = stub_read_body(fd, &has_auth);
    if (!body) return false;
    pthread_mutex_lock(&s->lock);
    s->has_auth = has_auth;
    stub_reply_t reply = s->handler(s, body);
    if (s->request_count < STUB_MAX_REQUESTS) {
        stub_request_t *r = &s->requests[s->request_count++];
        r->body = body;
        r->connection = connection;
        r->has_auth = has_auth;
    } else {
        free(body);
    }
    pthread_mutex_unlock(&s->lock);
    bool keep = reply.action == STUB_STALL;
    if (reply.action == STUB_ANSWER || reply.action == STUB_TRUNCATE) {
        const size_t len = reply.body ? strlen(reply.body) : 0;
        char header[256];
        int n = snprintf(header, sizeof header,
                         "HTTP/1.1 %d Stub\r\nContent-Type: application/json\r\n%s%sContent-Length: %zu\r\n\r\n",
                         reply.status, reply.header ? reply.header : "",
                         s->close_each ? "Connection: close\r\n" : "", len);
        stub_send(fd, header, (size_t)n);
        if (len > 0) stub_send(fd, reply.body, reply.action == STUB_TRUNCATE ? len / 2 : len);
        keep = reply.action == STUB_ANSWER && !s->close_each;
    }
    free(reply.body);
    return keep;
}

static inline void *stub_serve(void *arg) {
    loopback_stub_t *s = arg;
    struct pollfd fds[STUB_MAX_CONNECTIONS + 1] = { { .fd = s->listen_fd, .events = POLLIN } };
    int numbers[STUB_MAX_CONNECTIONS + 1] = { 0 };
    int open = 0;
    while (!s->stop) {
        if (poll(fds, (nfds_t)(1 + open), 20) <= 0) continue;
        for (int i = open; i >= 1; i--) {
            if ((fds[i].revents & (POLLIN | POLLHUP | POLLERR)) && !stub_serve_one(s, fds[i].fd, numbers[i])) {
                close(fds[i].fd);
                fds[i] = fds[open];
                numbers[i] = numbers[open];
                open--;
            }
        }
        if ((fds[0].revents & POLLIN) && open < STUB_MAX_CONNECTIONS) {
            int fd = accept(s->listen_fd, NULL, NULL);
            if (fd >= 0) {
                open++;
                fds[open].fd = fd;
                fds[open].events = POLLIN;
                fds[open].revents = 0;
                numbers[open] = ++s->accepted;
            }
        }
    }
    for (int i = 1; i <= open; i++) close(fds[i].fd);
    return NULL;
}

/* Listens on s->port, or on a free one for 0. */
static inline bool stub_listen(loopback_stub_t *s) {
    s->stop = false;
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    const int reuse = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(s->port);
    socklen_t addr_len = sizeof addr;
    if (s->listen_fd < 0 || bind(s->listen_fd, (struct sockaddr *)&addr, sizeof addr) != 0
        || listen(s->listen_fd, STUB_MAX_CONNECTIONS) != 0
        || getsockname(s->listen_fd, (struct sockaddr *)&addr, &addr_len) != 0) {
        return false;
    }
    s->port = ntohs(addr.sin_port);
    return pthread_create(&s->thread, NULL, stub_serve, s) == 0;
}

static inline bool stub_start(loopback_stub_t *s, stub_reply_t (*handler)(loopback_stub_t *, const char *), void *ctx) {
    memset(s, 0, sizeof *s);
    s->handler = handler;
    s->ctx = ctx;
    pthread_mutex_init(&s->lock, NULL);
    return stub_listen(s);
}

/* The endpoint goes away: connections are refused until stub_listen. */
static inline void stub_pause(loopback_stub_t *s) {
    s->stop = true;
    pthread_join(s->thread, NULL);
    close(s->listen_fd);
}

static inline void stub_stop(loopback_stub_t *s) {
    if (!s->stop) stub_pause(s);
    for (size_t i = 0; i < s->request_count; i++) free(s->requests[i].body);
    pthread_mutex_destroy(&s->lock);
}

/* Received requests whose body contains `needle`. */
static inline size_t stub_count(loopback_stub_t *s, const char *needle) {
    size_t n = 0;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < s->request_count; i++) {
        if (strstr(s->requests[i].body, needle)) n++;
    }
    pthread_mutex_unlock(&s->lock);
    return n;
}

/* The last received request whose body contains `needle`, or NULL. Borrowed until stub_stop. */
static inline const stub_request_t *stub_last(loopback_stub_t *s, const char *needle) {
    const stub_request_t *found = NULL;
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < s->request_count; i++) {
        if (strstr(s->requests[i].body, needle)) found = &s->requests[i];
    }
    pthread_mutex_unlock(&s->lock);
    return found;
}

/* Copies variables.molecule.<member> (or, with `atom` true, atoms[0].<member>) of a proposal's body. */
static inline bool stub_molecule_member(const char *body, bool atom, const char *member, char *out, size_t size) {
    cJSON *root = cJSON_Parse(body);
    const cJSON *node = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "variables"), "molecule");
    if (atom) node = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(node, "atoms"), 0);
    const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node, member));
    snprintf(out, size, "%s", text ? text : "");
    cJSON_Delete(root);
    return out[0] != '\0';
}

/* A ProposeMolecule reply for the molecule in `body`: a NULL status leaves the member out, NULL
 * reason and payload are null, and a NULL hash_override echoes the request's hash. */
static inline char *stub_proposal_reply(const char *body, const char *status, const char *reason,
                                        const char *payload_text, const char *hash_override) {
    cJSON *root = cJSON_CreateObject();
    cJSON *p = cJSON_AddObjectToObject(cJSON_AddObjectToObject(root, "data"), "ProposeMolecule");
    cJSON_AddStringToObject(p, "molecularHash", hash_override ? hash_override : "");
    if (status) cJSON_AddStringToObject(p, "status", status);
    if (reason) cJSON_AddStringToObject(p, "reason", reason); else cJSON_AddNullToObject(p, "reason");
    if (payload_text) cJSON_AddStringToObject(p, "payload", payload_text); else cJSON_AddNullToObject(p, "payload");
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (hash_override) return text;
    char *echoed = echo_molecular_hash(text, body);
    cJSON_free(text);
    return echoed;
}

#endif /* KNISHIO_TESTS_LOOPBACK_STUB_H */
