# Troubleshooting

Symptom-first guide for the Laravel auth package (`vendidit/auth-server-laravel`).
Most failures are config drift between the app and the Go auth-server — the JWT
secret, issuer, audience, and the app code have to line up on both sides.

---

## Tokens

### `401` on every request through `vendidit-jwt`

The access token isn't validating locally. Check, in order:

1. **`JWT_ACCESS_SECRET` matches the Go server.** Both must share the exact same
   value. After a rotation, set `JWT_ACCESS_SECRET_PREVIOUS` to the old value so
   in-flight tokens still validate (see [SERVICE_TOKENS.md](./SERVICE_TOKENS.md)
   and auth-server CLAUDE.md gotcha #3).
2. **`JWT_ISSUER` / `JWT_AUDIENCE` match.** Defaults are `ven-auth` /
   `ven-platform`. A mismatch fails with an issuer/audience error, not a
   signature error — enable debug logging to see which.
3. **Clock skew.** `jwt_leeway_seconds` is 30. If the app server's clock is more
   than 30s off, freshly-minted tokens read as "not yet valid". Sync NTP.

### Token valid but user is logged out within seconds (revocation gate)

`check_revocation` / `check_token_version` read keys the Go server owns
(`auth:blacklist:{jti}`, `auth:user_tv:{user_id}`) from the cache store named by
`AUTH_CACHE_STORE`. If that store points at a **different Redis** than the Go
server writes to, every token reads as revoked-or-stale.

- Point `AUTH_CACHE_STORE` at the shared Redis, **or**
- set `AUTH_CHECK_REVOCATION=false` + `AUTH_CHECK_TOKEN_VERSION=false` to fail
  open (acceptable only if you don't need sub-TTL logout-all).

The gate **fails open** when the cache store is unreachable — so an outage
won't lock everyone out, but it also won't enforce revocation. Watch the logs
for the cache-unreachable warning.

---

## SSO bridge

### `ShadowUserDenied` after a successful auth-server login

The auth-server authenticated the user, but the local resolver refused to
hydrate a shadow user. `ShadowUserDenied::reason()` tells you which:

- `no_local_account` — `create_missing` is `false` and no local row matched the
  `id_column` / `email_column`. Either flip `AUTH_BRIDGE_CREATE_MISSING=true` or
  pre-provision the local row.
- `deactivated` — a matched row is soft-deleted and `on_trashed` is `deny`. Set
  `AUTH_BRIDGE_ON_TRASHED=restore` (un-delete on login) or `adopt` (re-link in
  place), and `AUTH_BRIDGE_WITH_TRASHED=true` so the lookup sees trashed rows.
  Leave it `deny` if a soft-deleted user genuinely must not log back in.

### Re-login fails with a `UNIQUE(email)` violation

A previously soft-deleted user is re-provisioning as a brand-new row and
colliding on the email index. Turn on `AUTH_BRIDGE_WITH_TRASHED=true` so the
link/adopt lookup includes trashed rows and recognizes the returning user
instead of inserting a duplicate.

### Redirect after SSO goes somewhere unexpected / open-redirect

`SsoBridgeController` only honors a `next` param that is a same-origin relative
path; anything else falls back to `redirect_after_login`. If your post-login
redirect "isn't working", confirm you're passing a leading-slash relative path
(`/dashboard`), not an absolute URL.

### Multiple user types — wrong guard gets the session

Use `SessionBridgeFactory` (v0.7.0+) rather than one global bridge. Declare an
instance per guard under `vauth.bridge.instances` and resolve with
`app(SessionBridgeFactory::class)->for('<name>')`. A bare
`app(SessionBridge::class)` always targets the base `vauth.bridge.guard`. See
[SSO_BRIDGE.md → Multiple user types](./SSO_BRIDGE.md).

### CSRF / rate-limit on the bridge callback

The bridge routes are mounted under `vauth.bridge.route_prefix`
(default `auth/vendidit`). They run through the app's normal `web` middleware,
so:

- **CSRF:** the login POST needs a valid CSRF token like any Laravel form. If
  you mount the routes outside the `web` group, add `VerifyCsrfToken` yourself
  or except the callback explicitly.
- **Rate limiting:** apply Laravel's `throttle` middleware to the prefix to cap
  brute-force attempts — the package does not add a throttle for you.

---

## Service-to-service (m2m)

### `invalid_client` when minting an outbound token

`AUTH_M2M_CLIENT_ID` / `AUTH_M2M_CLIENT_SECRET` are wrong, or the client was
minted against a different auth-server environment. The secret is shown **once**
at creation (`POST /admin/m2m-clients`) — if you lost it, rotate the client and
update the secret manager. See [SERVICE_TOKENS.md](./SERVICE_TOKENS.md).

### Inbound m2m request rejected by `vauth.service_only`

The caller's token isn't a client-credentials (service) token, or it's signed
with a secret this app doesn't know. Confirm both services share
`JWT_ACCESS_SECRET` and that the caller actually requested a service token, not
a user token.

---

## Offline mode

### Flow methods throw `OfflineModeException`

`AUTH_ENABLED=false` (or `vauth.enabled`) puts the package in offline mode: flow
methods throw, read-state methods return `null`/`false`. This is intentional for
local dev without the auth-server. Set `AUTH_ENABLED=true` to re-enable.

---

## Still stuck?

Turn on debug logging and reproduce — `SsoBridgeController` logs `VenAuthException`
at error level with the failing step. Cross-check the failing field against the
Go server's `app` row (`GET /admin/apps/{code}`): redirect URLs, allowed email
domains, and allowed auth methods are all enforced server-side and surface as
generic `400`/`403` responses on the client.
