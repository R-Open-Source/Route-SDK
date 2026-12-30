/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for linking permission.
 * All handles are opaque integers, scoped to the engine that issued them.
 */
#ifndef ROUTE_SDK_V1_H
#define ROUTE_SDK_V1_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define ROUTE_ABI_V1 0x00010000u
#define ROUTE_DEFAULT_PORT 8788u
typedef uint64_t route_engine;
typedef uint64_t route_handle;
typedef struct { const uint8_t *ptr; size_t len; } route_span;
typedef struct {
    uint32_t kind;
    int32_t status;
    uint64_t id;
    uint64_t host;
    route_handle object;
    route_span meta;
    route_span data;
    void *owner;
} route_event;

enum route_status {
    ROUTE_OK = 0, ROUTE_END = 1, ROUTE_POLL_TIMEOUT = 2,
    ROUTE_VERSION = -1, ROUTE_PROTOCOL = -2, ROUTE_FLOW_CONTROL = -3,
    ROUTE_UNAUTHENTICATED = -4, ROUTE_REVOKED = -5, ROUTE_FORBIDDEN = -6,
    ROUTE_NOT_FOUND = -7, ROUTE_INVALID_ARGUMENT = -8, ROUTE_TOO_LARGE = -9,
    ROUTE_CONFLICT = -10, ROUTE_BUSY = -11, ROUTE_UNAVAILABLE = -12,
    ROUTE_DEADLINE = -13, ROUTE_CANCELLED = -14, ROUTE_OUTCOME_UNKNOWN = -15,
    ROUTE_INTERNAL = -16, ROUTE_CONFIGURATION = -30, ROUTE_NETWORK = -31,
    ROUTE_CONNECT_TIMEOUT = -32, ROUTE_SECURITY = -33
};
enum route_command {
    ROUTE_BIND = 1, ROUTE_ACCEPT = 2, ROUTE_AUTHENTICATE = 3, ROUTE_CONNECT = 4,
    ROUTE_OPEN = 5, ROUTE_OPEN_CIPHERTEXT = 6, ROUTE_SEND = 7, ROUTE_SEND_FRAGMENT = 8,
    ROUTE_RECV = 9, ROUTE_RECV_FRAGMENT = 10, ROUTE_REAUTH = 11,
    ROUTE_WAIT_CLOSED = 12, ROUTE_WAIT_CANCELLED = 13, ROUTE_UNARY = 14,
    ROUTE_ADDRESS = 15
};
enum route_control {
    ROUTE_RELEASE = 101, ROUTE_CLOSE = 102, ROUTE_IS_CLOSED = 103, ROUTE_FINISH = 104,
    ROUTE_CANCEL_STREAM = 105, ROUTE_BIND_INSTANCE = 106, ROUTE_INSTANCE_READY = 107,
    ROUTE_SEND_LEASE = 108, ROUTE_GO_AWAY = 109, ROUTE_CANCEL_REQUEST = 110,
    ROUTE_REVOKE = 111, ROUTE_STATS = 112, ROUTE_VALIDATE_ROOTS = 113,
    ROUTE_PARSE_ADDRESS = 114
};
enum route_event_kind {
    ROUTE_RESULT = 1, ROUTE_VERIFY_PEER = 2, ROUTE_AUTH = 3,
    ROUTE_AUTHORIZE = 4, ROUTE_DISPATCH = 5, ROUTE_CLOSED = 6, ROUTE_RETIRE = 7
};

uint32_t route_v1_abi(void);
route_engine route_v1_create(void); /* Zero on failure. */
int32_t route_v1_destroy(route_engine engine);
/* Inputs are copied on entry, and may be freed on return. Empty spans may be NULL.
 * Metadata is UTF-8 JSON. data contains opaque bytes, never a C string.
 * Every accepted ticket is unique and nonzero until its result is consumed. */
int32_t route_v1_start(route_engine engine, uint32_t op, uint64_t ticket,
                       route_handle object, route_span meta, route_span data);
/* Exactly one poller per engine. On ROUTE_OK dispose the result exactly once.
 * On timeout or error the output is untouched. */
int32_t route_v1_poll(route_engine engine, uint32_t timeout_ms, route_event *out);
/* out may be NULL if no returned metadata is needed. */
int32_t route_v1_control(route_engine engine, uint32_t op, route_handle object,
                         route_span meta, route_event *out);
/* Reply exactly once to VERIFY_PEER / AUTH / AUTHORIZE / DISPATCH unless retired. */
int32_t route_v1_reply(route_engine engine, uint64_t id, int32_t status, route_span meta);
/* The original event owns both output spans. Do not shallow-copy or free them.
 * Dispose releases the spans, NOT the separate numeric object handle. */
void route_v1_dispose(route_event *event);

#ifdef __cplusplus
}
#endif
#endif
