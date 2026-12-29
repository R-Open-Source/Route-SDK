// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

/*
 * Exercise the actual binary from plain C, including ticket and lifetime checks.
 */
#include "route.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const route_span empty = { NULL, 0 };
    route_event ev = {0};
    assert(route_v1_abi() == ROUTE_ABI_V1);
    route_engine engine = route_v1_create();
    assert(engine);
    assert(route_v1_poll(engine, 0, &ev) == ROUTE_POLL_TIMEOUT);
    assert(route_v1_start(engine, ROUTE_RECV, 0, 12, empty, empty) == ROUTE_INVALID_ARGUMENT);
    assert(route_v1_start(engine, 9999, 1, 0, empty, empty) == ROUTE_INVALID_ARGUMENT);
    route_span bad = {NULL, 4};
    assert(route_v1_start(engine, ROUTE_SEND, 2, 0, empty, bad) == ROUTE_INVALID_ARGUMENT);
    assert(route_v1_start(engine, ROUTE_RECV, 7, 0, empty, empty) == ROUTE_OK);
    assert(route_v1_start(engine, ROUTE_RECV, 7, 0, empty, empty) == ROUTE_CONFLICT);
    assert(route_v1_poll(engine, 5000, &ev) == ROUTE_OK);
    assert(ev.kind == ROUTE_RESULT && ev.id == 7 && ev.status == ROUTE_NOT_FOUND);
    route_v1_dispose(&ev);
    assert(!ev.owner && ev.data.len == 0 && ev.meta.len == 0);
    assert(route_v1_control(engine, ROUTE_RELEASE, 9876, empty, NULL) == ROUTE_NOT_FOUND);
    assert(route_v1_reply(engine, 17, ROUTE_OK, empty) == ROUTE_NOT_FOUND);
    assert(route_v1_destroy(engine) == ROUTE_OK);
    assert(route_v1_destroy(engine) == ROUTE_NOT_FOUND);
    puts("C ABI v1 lifecycle OK");
    return 0;
}
