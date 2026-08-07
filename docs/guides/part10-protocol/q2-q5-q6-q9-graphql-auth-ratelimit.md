# API Auth & Rate Limiting (§6.4q5/q6/q9)

*Index: q5, q6, q9 · WU-04 · Priority P1*

Two modules previously existed as **stubs that looked functional but weren't**: `ApiAuth::validate_key` accepted any non-empty string, and `RateLimiter::check` unconditionally returned `Allowed` regardless of usage. Neither had ever been wired into the actual HTTP router. Both are now real.

## Auth: `aevor_api::auth`

`ApiKeyRegistry` stores `BLAKE3(key) → scopes`, never the plaintext key. Validation compares against every registered hash with a constant-time comparison (no early return on the first byte mismatch), so timing cannot leak how close a guessed key was.

**Fails closed, not open:** a key that doesn't match anything is rejected. A key presented when no registry is configured is *also* rejected — it is never silently treated as "no key was sent." This matters: if an invalid key quietly downgraded to unauthenticated access, an attacker could probe candidate keys for free at the unauthenticated rate limit, with zero cost for wrong guesses. Getting the key wrong must cost something (an outright 401), not nothing.

Auth itself is **optional** by design: omitting a key entirely is not a failure — it's the unauthenticated path, which still exists and still works, just at the lower rate limit.

## Rate limiting: `aevor_api::rate_limiting`

`RateLimiter` now tracks a genuine 60-second sliding window per caller key — each check evicts timestamps older than the window, then admits the request only if the caller is still under their policy's per-minute limit. `Limited` responses report a real `retry_after_ms`, computed from how long until the oldest timestamp in the window ages out.

**Poison-safe:** a panic in one request while holding the internal lock does not silently disable rate limiting for every subsequent caller — the lock is recovered, not treated as a license to skip the check.

## Wired into the real router

`RestServer::router()` composes two layers over the routes: a router-wide `authenticate_and_rate_limit` layer that validates any presented key and enforces the rate limit, then a **per-route** `require_scope` layer that checks the authenticated caller's granted scopes against what that specific route needs.

1. **Auth first.** An invalid key is rejected with 401 before it can consume any rate-limit budget — an attacker flooding invalid keys shouldn't also be able to burn through a legitimate caller's allowance.
2. **Rate limiting second**, keyed by the validated API key when authenticated, or by the caller's real socket address (via `axum::extract::ConnectInfo`, wired through `into_make_service_with_connect_info`) when not — so unauthenticated callers don't share one global bucket, which would let one abusive client starve everyone else.
3. **Scope enforcement third, per route.** `POST /tx` requires `Write`; `GET /object/:id` requires `Read`. This is `00b`'s explicit Auth requirement — *"an API key cannot exceed its scope"* — and it only constrains callers who actually presented a key: a Read-only key is rejected with 403 from the write route, while unauthenticated (no-key) access is governed separately by whether a route requires auth at all.

A default, unconfigured `MiddlewareStack` gates nothing — this is deliberate: a deployment that hasn't opted into either check should behave exactly as WU-04's earlier milestones (q1/q8) already tested and shipped.

## Status

Both modules and the wiring are implemented and tested — 22 new tests across `auth`, `rate_limiting`, and `rest` (the last group proving the gating over real HTTP via `axum::Router::oneshot`, not just the underlying types in isolation, including the scope-exceeded/scope-sufficient pair `00b` specifically requires). `q7` (multi-network routing) and `q3`/`q4` (gRPC/WebSocket surfaces) remain open.

---

# GraphQL surface (§6.4q2)

`aevor_api::graphql` exposes the identical two operations REST does — `object(id)` query, `submitTransaction(signedTransactionJson)` mutation — by **delegating to the same `RestBridge`** rather than reimplementing submit-or-verify logic a second time. There is exactly one place that decides whether a Merkle proof is valid or a transaction was forwarded unmodified, and this module is not it.

**Generic over `NodeConnection`**, matching the REST handlers' own design (`Query<C>`/`Mutation<C>`) — `build_schema` is the production entry point (`TcpNodeConnection`); `build_schema_over` lets tests inject an in-process fake, exercising the resolvers against real logic without a bound socket.

**Why the transaction argument is a JSON string, not a native GraphQL input type:** a `SignedTransaction` is a deeply nested Rust type (multi-scheme keys, multi-signatures, optional privacy proofs) owned by `aevor-core`. Re-deriving that whole graph as GraphQL input types would duplicate the wire format in a second place that could drift from the first. The mutation accepts the same JSON shape REST's `POST /tx` body already uses.

**Wired into the real router** at `POST /graphql`, alongside `/tx` and `/object/:id`, gated by the identical `authenticate_and_rate_limit` + `require_scope` middleware — proven directly: an invalid key is rejected before reaching the GraphQL executor, and the rate limit trips at the same threshold, exactly as REST does. `/graphql` requires `Read` scope uniformly; splitting that requirement by *operation type* (Read for queries, Write for mutations) would need inspecting the parsed GraphQL document rather than the route alone, and is not yet implemented — stated here rather than left implicit.

**Status:** 9 tests (6 at the schema level, 3 proving the wired HTTP endpoint), including a forged proof surfacing as a GraphQL error rather than a successful result, and malformed transaction JSON rejected before reaching the bridge.
