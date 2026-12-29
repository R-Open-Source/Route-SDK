// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

/* Minimal loopback-only interoperability example. See examples/echo.rs.
 * Read a test endpoint and its public trust anchor as one JSON line from stdin.
 * Production callers must provision trust and user credentials independently.
 */
#include "route.h"
#include <stdio.h>
#include <string.h>

static route_span bytes(const char *s) {
    route_span v = {(const uint8_t *)s, strlen(s)};
    return v;
}

static int transact(route_engine engine, uint64_t ticket, uint32_t op,
                    route_handle handle, const char *meta, const char *body,
                    route_event *event) {
    int rc = route_v1_start(engine, op, ticket, handle, bytes(meta), bytes(body));
    if (rc != ROUTE_OK) return rc;
    /* There is one outstanding command and no inbound host in this example. */
    rc = route_v1_poll(engine, 10000, event);
    if (rc != ROUTE_OK) return rc;
    if (event->kind != ROUTE_RESULT || event->id != ticket) return ROUTE_PROTOCOL;
    return event->status;
}

int main(void) {
    char config[8192];
    if (route_v1_abi() != ROUTE_ABI_V1 || !fgets(config, sizeof(config), stdin)) return 1;
    route_engine engine = route_v1_create();
    route_event result = {0};
    int rc = transact(engine, 1, ROUTE_CONNECT, 0, config, "demo", &result);
    route_handle conn = result.object;
    route_v1_dispose(&result);
    if (rc == ROUTE_OK) {
        const char *op = "{\"service_id\":\"demo\",\"api_major\":1,\"operation\":\"echo\","
            "\"mode\":\"unary\",\"codec\":\"bytes\",\"protection\":\"transport\","
            "\"budget_ms\":3000}";
        const char *payload = "hello from C";
        rc = transact(engine, 2, ROUTE_UNARY, conn, op, payload, &result);
        if (rc == ROUTE_OK && (result.data.len != strlen(payload) ||
                               memcmp(result.data.ptr, payload, result.data.len) != 0))
            rc = ROUTE_PROTOCOL;
        if (rc == ROUTE_OK) puts("C -> Route -> Rust echo OK");
        route_v1_dispose(&result);
        route_v1_control(engine, ROUTE_CLOSE, conn, bytes(""), NULL);
        route_v1_control(engine, ROUTE_RELEASE, conn, bytes(""), NULL);
    }
    route_v1_destroy(engine);
    if (rc) fprintf(stderr, "Route status %d\n", rc);
    return rc != ROUTE_OK;
}
