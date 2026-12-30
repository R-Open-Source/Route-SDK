# Route C ABI v1

This document describes the public in-process interface in [route.h](../include/route.h). Integers use the native C representation. No Rust type, allocator, application pointer or asynchronous callback crosses the boundary. ABI v1 and the SDK package version are separate. This preview expects `route_v1_abi() == 0x00010000`.

## Link the library

Use the exact target of your executable. Keep one copy of the runtime in a process. Load the runtime after a fork, or exec a new process. The runtime uses worker threads.

| Target | Library and additional link inputs |
| --- | --- |
| Linux | `libroute.a -lpthread -ldl -lm` with the matching glibc or musl target |
| macOS, iOS | `libroute.a` and the target SDK's system libraries. macOS 11+ or iOS 15+. Match simulator and device architectures explicitly |
| Android | `libroute.a -llog -ldl -lm` with the NDK for API 24 or later |
| Windows x64 | `route.lib ws2_32.lib userenv.lib bcrypt.lib advapi32.lib secur32.lib crypt32.lib ntdll.lib kernel32.lib` and the MSVC runtime |

The Linux example assumes GCC's unwind support. For cross-linkers without a default unwind runtime, link the matching libunwind as well.

Use a dedicated poller and a queue for application work. The [small C example](../examples/echo.c) has only one request at a time. Server code must keep polling while authentication, dispatch or I/O is pending.

## Lifetimes and errors

1. Call `route_v1_create()`. Zero means initialization failed. All handles belong to this engine. Zero denotes the absence of a handle.
2. Use `route_v1_start(engine, op, ticket, object, meta, data)` with a unique nonzero 64-bit application ticket. The inputs are copied during the call. Return code `ROUTE_OK` means accepted. Otherwise there will be no result. Do not reuse a ticket until its result is polled.
3. Call `route_v1_poll(engine, timeout_ms, &event)` from one thread. Zero timeout is nonblocking. A timeout leaves the output untouched. A successful poll returns an owned event. Match on `kind` first, then `id`. Result and host notification IDs have separate meanings.
4. Read the event's read-only spans before `route_v1_dispose(&event)`. Dispose each successful output exactly once. Never copy its owner pointer, retain its buffers or call `free` on them. Synchronous controls also require disposal if they succeed with a non-null output. Always pass empty, aligned output storage.
5. Keep the numeric object returned in successful `ROUTE_RESULT` events. Release each owned handle with `ROUTE_RELEASE` after use. Host notifications grant only borrowed handles. Close connections, finish or cancel streams and cancel outstanding requests before shutdown. Stop the poller, then destroy the engine. Destroying it invalidates all handles.

Input `route_span` values point to valid immutable memory for the call. Lengths are in bytes. An empty span may have a null pointer. Metadata is UTF-8 JSON, up to 256 KiB. An empty metadata span means JSON null. `data` is opaque binary, up to 16 MiB per submission, subject to smaller call limits. Do not log credentials, secret keys or user payloads.

`ROUTE_RESULT.status` is `ROUTE_OK` on success. `ROUTE_END` means the receive half ended cleanly. It is distinct from an empty message. Negative codes describe errors, as listed in [route.h](../include/route.h). A successful poll may carry an unsuccessful operation. `ROUTE_BUSY` indicates contention or a full resource budget. Drain events before submitting more work. Cancellation or loss of a connection does not undo previously committed actions. Check application state before retrying a write.

## Route addresses

SDK 1.0.0-pre.3 adds commands without changing the ABI number, function signatures or structure layout. Pin a compatible runtime and header together. `ROUTE_PARSE_ADDRESS` (control 114, object 0) accepts `{"address":"route://example.org"}`. It returns a kind of `direct` with `host` and `port`, `encrypted` with no location, or `id` with an opaque `id`. Parsing performs no network lookup and establishes no trust. The project default port is 8788 for UDP and TCP. Use brackets for IPv6 in a URI.

Use `ROUTE_ADDRESS` (command 15) with an `action` in the metadata. Wait for each result before using its handle or returned bytes. Binary values in JSON are unpadded base64url. The separate data span always uses raw bytes.

| Action | Object and input | Successful result |
| --- | --- | --- |
| `generate_device` | 0 | `public` metadata and a 32-byte device secret in data |
| `generate_issuer` | 0 | `public` metadata and the independent PKCS#8 signing key in data |
| `new_id` | 0 | Opaque random `id` |
| `issue` | 0, signing key in data, fields below | Encrypted `address` and `issuer_public` |
| `create` | 0 | A new address book handle in object |
| `add_device` | Book, 32-byte device secret in data | `kid` and `public` |
| `trust_issuer` | Book, independently trusted issuer `public` | `kid` |
| `install` | Book, expected `id` and encrypted `address` | Accepted `id`, `version` and `digest` |
| `mark` | Book, `id` | Current version record, with a null digest after revocation |
| `restore` | Book, saved `id`, `version` and `digest` | Restore the floor, or revoke through this version with an explicit null digest |
| `remove_issuer`, `remove_device` | Book, `kid` | Remove one trusted issuer or device key |

For issuance provide the case-sensitive `id`, direct URI `target`, authenticated `device_public`, positive integer `version`, exclusive Unix expiry in seconds `expires_at`, and active server leaf certificate DER in `leaf`. Optional fields are `server_name` and `paths`. Keep the same ID and increment the version when any endpoint field changes, including the expiry or the certificate. Rotate keys by trusting the new public key before retiring the old key. Store secrets securely, copy generated bytes before disposal, clear private buffers after use and release the book with `ROUTE_RELEASE`.

Command `ROUTE_CONNECT` accepts a direct URI with an optional independent `server_name`. For an encrypted URI or permanent ID, provide `address_book` and omit `server_name`. Set `expected_id` when credentials are scoped to one ID. Roots and authentication proofs always come from the calling application. For a permanent ID, install the device-specific envelope in the same book before connecting. A host using an online directory must fetch and verify the latest response before each new ID connection and stop on failure. Persist the returned mark in protected storage before dialing and restore it before loading an envelope after restart. Never treat the ID as an authorization token. The [optional online directory profile](directory.md) defines the separate Route session, selector, query and persistence order.

## Connection metadata

Supply numeric `address` values with a port, for example `127.0.0.1:8788` or `[::1]:8788`. Set `server_name` to the independently provisioned certificate name. Certificates are DER bytes encoded as unpadded base64url. A trust store is a nonempty array of up to 64 certificates. An identity is an object with `chain` (leaf first) and `key` (unpadded base64url DER private key, preferably PKCS#8).

```json
{
  "address": "127.0.0.1:8788",
  "server_name": "localhost",
  "trust": ["<base64url DER trust anchor>"],
  "role": "client",
  "scheme": "reign-access",
  "settings": {"paths": "prefer_quic", "suite": "aes256"}
}
```

This is a `ROUTE_CONNECT` request. Send the credential proof as raw `data`. A Reign client uses an access token obtained through OAuth. Keep refresh tokens out of this channel. Add `identity` and a nonzero application-defined `host` ID for authenticated service connections that accept reverse calls. Supported roles are `client`, `service` and `peer`. A service or peer must meet the corresponding certificate and host policy. Never accept credentials solely on the basis of a role string.

For `ROUTE_BIND` supply `address` and `identity`. Optional fields are `role`, `client_trust` and `settings`. Use `client_trust` for mutual TLS. The returned `address` includes the assigned port when binding port zero.

All `settings` fields are optional. Supported paths are `quic`, `tcp_tls` and `prefer_quic`. Suites are `aes256` and `chacha20`. No insecure path or certificate bypass is provided. The defaults are defined in [config.rs](../src/config.rs). Other settings include `frame_max`, `channels_max`, `adaptive_quic`, `quic_wait_ms`, `connect_timeout_ms`, `probe_after_ms`, `disconnect_after_ms`, `assembly_bytes` and `controls_per_second`.

## Asynchronous commands

The names in the tables omit the `ROUTE_` prefix. Each row uses one new ticket. A resolved command reports its ticket as `event.id`.

| Command | Target | Input and successful result |
| --- | --- | --- |
| BIND | 0 | Server options above → owned listener and `address` |
| ACCEPT | listener | No input → owned incoming connection. Post the next accept separately |
| AUTHENTICATE | incoming | `{"host":1}` with a nonzero host ID → owned connection. Each incoming handle can authenticate once. Release the incoming handle after completion |
| CONNECT | 0 | Client options and proof → owned connection. Both connection commands return `peer`, `session_id`, `frame_max` and `channels_max` |
| OPEN | connection | `{"open": …, "limits": …}` → owned stream with `channel` and optional `request_id` |
| OPEN_CIPHERTEXT | connection | Same shape, for externally encrypted `end_to_end` content. Requires a dedicated ciphertext handler |
| SEND | stream | One whole message in `data` |
| SEND_FRAGMENT | stream | Payload in `data` and `{"eom":true}` on the final fragment, false otherwise |
| RECV | stream | Whole message in `event.data` or `ROUTE_END` |
| RECV_FRAGMENT | stream | Fragment in `event.data` with `eom` in metadata, or `ROUTE_END` |
| REAUTH | connection | `{"scheme":"reign-access"}` and fresh proof in `data` |
| WAIT_CLOSED | connection | Completes with the connection close reason in `status` |
| WAIT_CANCELLED | stream | Completes when the stream is cancelled |
| UNARY | connection | The open object directly, plus one request in `data` → response in `event.data` |

For a stream keep at most one receive and one send pending. The two directions may progress concurrently. Await completion of a send before `FINISH`. Choose one receive mode per message. The host returns a final dispatch result only after finishing its I/O.

### Open object

```json
{
  "service_id": "demo",
  "api_major": 1,
  "operation": "echo",
  "mode": "unary",
  "codec": "bytes",
  "protection": "transport",
  "budget_ms": 3000
}
```

Modes are `unary`, `server_stream`, `client_stream` and `bidi`. Codecs are `bytes`, `json` and `cbor`. Optional fields include `idempotency_key`, `space_hint` and `context`. A context is a map of string keys to tagged values. Values can be null, `{"int":"42"}`, `{"text":"example"}`, `{"bytes":"AQI"}`, `{"bool":true}`, `{"array":[…]}` or `{"map":{…}}`. Use only context authorized by the host.

Omit `limits` to use defaults, or pass an object containing `message_max` in bytes, `idle_ms` and `lifetime_ms`, with optional `bytes_per_second`. A budget is measured in milliseconds. Transport encryption protects the connection. For `end_to_end` calls, the application supplies and authenticates the ciphertext itself.

## Host events

A host is identified by the numeric `host` field supplied during authentication or connection. Read `event.host` to find the appropriate application state. Reply once to kinds 2–5 using `route_v1_reply(engine, event.id, status, meta)`. Success is zero. Use an error from −1 to −16 to reject a request. On an unknown host or unsupported policy, fail closed. Keep polling while handling requests. Do not reply to closed or retired events.

| Kind | Incoming fields | Successful reply or action |
| --- | --- | --- |
| VERIFY_PEER | `peer`, `role` | Empty after checking the expected remote identity |
| AUTH | `peer`, `role`, `scheme`, optional `previous` principal ID and proof in `data` | `binding`, `session_id` and `ttl_ms`. Retain local claims keyed by this event ID |
| AUTHORIZE | `peer`, `role`, `session_id`, optional `principal` ID, `open`, borrowed lease handle in `object` | `request_id` and `budget_ms`, optionally `limits` and `ciphertext`. Keep authorized state by event ID |
| DISPATCH | `admission` ID, `channel`, `ciphertext`, remaining `budget_ms`, borrowed stream handle in `object` | Use only that admission and protection mode. Finish pending I/O and reply with empty metadata before returning the stream |
| CLOSED | `session_id`, optional `channel` and `reason` | Notify application code |
| RETIRE | Retired callback ID in `id` | Cancel local work and release claims and admission state for that ID. Late replies are invalid |

The `peer` object contains `address`, `transport`, `suite` and a `certificates` array. The runtime performs TLS verification. The application remains responsible for identity, permissions, expiry and revocation. Never release a borrowed lease or dispatch stream yourself.

## Synchronous controls

Call `route_v1_control(engine, op, target, meta, out)`. Pass null for `out` when no return metadata is required.

| Control | Target and metadata |
| --- | --- |
| RELEASE | Owned numeric object |
| CLOSE, IS_CLOSED | Connection. The query returns a JSON boolean |
| FINISH, CANCEL_STREAM | Stream. Finish closes the sending half |
| BIND_INSTANCE, INSTANCE_READY | Connection or borrowed leases. Bind with `{"reference":"instance-id"}`. Ready returns a boolean |
| SEND_LEASE | Connection with `kind` (`instance` or `grant`), `reference`, `epoch`, `ttl_ms` and optional `until_ms` |
| GO_AWAY | Connection with `reason` and `drain_ms` |
| CANCEL_REQUEST | Application ticket. Still consume the final result, which may have already completed |
| REVOKE | Active authentication or authorization event ID |
| STATS | Connection. Returns channel counts, byte counts, QUIC RTT in microseconds if available, fragment size and probe counts |
| VALIDATE_ROOTS | Zero with a trust store array |
