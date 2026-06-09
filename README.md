# vendidit/auth-server-laravel

📚 **Full documentation**: [docs.auth.vendidit.com](https://docs.auth.vendidit.com/auth-server-laravel/overview/)

Laravel adapter for the [Vendidit auth-server][auth-server]. Wraps the framework-agnostic core ([`vendidit/auth-server-php`](../auth-server-php)) in a custom Guard that verifies JWTs locally, role/permission/app middleware, a `VenAuth` Facade, Blade directives, and a `HasVenAuth` trait you drop onto your existing `User` model.

Use this when you're building a Laravel app and need to authenticate against the Vendidit platform. The package itself is thin glue — heavy lifting (JWT validation, transport, error mapping) lives in `auth-server-php`, which this package depends on.

## Install

```bash
composer require vendidit/auth-server-laravel
php artisan vendor:publish --tag=vauth-config
```

## Configure

`.env`:

```env
AUTH_SERVER_URL=https://auth.vendidit.com
JWT_ACCESS_SECRET=<shared with auth-server>
AUTH_APP_CODE=marketplace-buyer
```

`config/auth.php`:

```php
'defaults' => ['guard' => 'web'],
'guards'   => ['web' => ['driver' => 'vendidit-jwt', 'provider' => 'users']],
'providers'=> [
    'users' => [
        'driver' => 'vendidit',
        // optional — Pattern B (composable). Omit for stateless mode.
        'model'  => \App\Models\User::class,
    ],
],
```

Drop the `HasVenAuth` trait on `App\Models\User` (Pattern B):

```php
use Vendidit\AuthServer\Laravel\Concerns\HasVenAuth;

class User extends Authenticatable {
    use HasVenAuth;
}
```

## Use

The 80% case in <30 lines.

```php
// routes/api.php
Route::middleware('vauth')->group(function () {
    Route::get('/me', fn () => auth()->user());
    Route::middleware('vauth.role:seller')->group(function () {
        Route::post('/auctions', [AuctionController::class, 'store']);
    });
    Route::middleware('vauth.permission:orders:create')->group(function () {
        Route::post('/orders', [OrderController::class, 'store']);
    });
});

// Anywhere — login via the Facade. Persists tokens via the SessionStore.
use Vendidit\AuthServer\Laravel\Facades\VenAuth;

$resp = VenAuth::login($email, $password, ['rememberMe' => true]);
if ($resp->requiresTwoFactor) {
    return redirect()->route('vauth.2fa.prompt');
}
return redirect()->intended('/dashboard');

// Anywhere in a controller — current user.
$user = auth()->user();             // VenAuthUser OR your App\Models\User
$user->hasRole('org_admin');        // ← reads the JWT claim
$user->hasPermission('orders:read');
$user->orgId();
```

<details>
<summary><strong>Full API surface</strong></summary>

### Middleware reference

| Alias | Effect |
|---|---|
| `vauth` | 401 if no valid token. |
| `vauth.role:a,b` | 403 unless any of the listed roles is on the token. `system_admin` bypasses. |
| `vauth.permission:orders:create` | 403 unless permission is on the token. `system_admin` bypasses. |
| `vauth.app:marketplace-seller` | 403 unless the token's `app_code` matches. |
| `vauth.org:{orgId}` | 403 unless the token is scoped to the org targeted by the route. |
| `vauth.no_imp` | 403 if the actor is impersonating. Use on destructive ops. |

Error envelope matches the auth-server's `WriteAPIError` shape:

```json
{ "code": "FORBIDDEN", "message": "missing permission orders:create", "details": {"required": "orders:create"} }
```

### Blade directives

```blade
@vauth
    Welcome, {{ auth()->user()->principal->displayName ?? 'friend' }}!
@endvauth

@vguest
    <a href="{{ route('vauth.login') }}">Log in</a>
@endvguest

@vrole('seller', 'org_admin')  ... @endvrole
@vperm('orders:create')        ... @endvperm
@vapp('marketplace-seller')    ... @endvapp
@vimpersonating
    <div class="banner">Acting as {{ auth()->user()->principal->email }}</div>
@endvimpersonating
```

### Facade

```php
use Vendidit\AuthServer\Laravel\Facades\VenAuth;

VenAuth::validateBearer($header);
VenAuth::login($email, $password, $opts);
VenAuth::refresh();
VenAuth::logout();
VenAuth::me();
VenAuth::flows()->requestPasswordReset($email);
// ... every method on the underlying AuthClient + Flows.
```

</details>

<details>
<summary><strong>Advanced configuration</strong></summary>

Every config value with its default. Override via env vars or by publishing `config/vauth.php` and editing directly.

| Key | Env | Default | Purpose |
|---|---|---|---|
| `base_url` | `AUTH_SERVER_URL` | `http://localhost:8080` | Auth-server root. |
| `api_prefix` | `AUTH_SERVER_API_PREFIX` | `/api/v1` | Match server's `API_PREFIX`. |
| `app_code` | `AUTH_APP_CODE` | — | Sent on login/register; also as `X-App-Code`. |
| `http_timeout_seconds` | `AUTH_HTTP_TIMEOUT` | `10` | Per-request timeout. |
| `jwt_access_secret` | `JWT_ACCESS_SECRET` | — (required) | Shared HS256 secret. |
| `jwt_access_secret_previous` | `JWT_ACCESS_SECRET_PREVIOUS` | — | Zero-downtime rotation slot. |
| `jwt_issuer` | `JWT_ISSUER` | `ven-auth` | |
| `jwt_audience` | `JWT_AUDIENCE` | `ven-platform` | |
| `jwt_leeway_seconds` | — | `30` | Skew tolerance. |
| `check_revocation` | `AUTH_CHECK_REVOCATION` | `true` | Read `auth:blacklist:{jti}`. |
| `check_token_version` | `AUTH_CHECK_TOKEN_VERSION` | `true` | Read `auth:user_tv:{user_id}` for logout-all. |
| `cache_store` | `AUTH_CACHE_STORE` | default | Which Laravel cache store backs revocation lookups. |
| `session_mode` | `AUTH_SESSION_MODE` | `bearer` | `bearer` (header) or `cookie` (HttpOnly). |
| `cookie_name` | `AUTH_COOKIE_NAME` | `vauth_session` | |
| `cookie_domain` | `AUTH_COOKIE_DOMAIN` | request host | Use `.vendidit.com` for cross-subdomain SSO. |
| `cookie_secure` | `AUTH_COOKIE_SECURE` | `true` | |
| `cookie_same_site` | `AUTH_COOKIE_SAME_SITE` | `Lax` | |
| `csrf_header_name` | `AUTH_CSRF_HEADER` | `X-CSRF-Token` | |
| `refresh_lock_ttl_seconds` | `AUTH_REFRESH_LOCK_TTL` | `10` | Cross-replica refresh mutex TTL. |
| `sso_callback_url` | `AUTH_SSO_CALLBACK_URL` | — | App's public callback path. |
| `sso_pkce_enabled` | `AUTH_SSO_PKCE_ENABLED` | `true` | Always-on PKCE. |
| `scaffold_routes` | `AUTH_SCAFFOLD_ROUTES` | `false` | Load opt-in scaffold routes. |
| `enabled` | `AUTH_ENABLED` | `true` | Master switch. |

### Secret rotation

`JWT_ACCESS_SECRET_PREVIOUS` is the rotation slot. Validators try the active secret first and fall back to the previous **only on signature mismatch** — exp/aud/iss errors never re-attempt. Clear the previous slot once max token lifetime has elapsed.

### Stateless mode (no Eloquent model)

Set `'users' => ['driver' => 'vendidit']` (no `model` key). The Guard hands you a `VenAuthUser` populated directly from the JWT claims. No DB query per request.

### Custom session storage

Bind a `Vendidit\AuthServer\Contracts\SessionStore` implementation in your `AppServiceProvider` to override the default in-memory store with cookies / PHP sessions / Redis.

### Redis revocation

Set `AUTH_CACHE_STORE=redis` to wire the package's hot-path revocation lookups to your Redis cache (which the Go auth-server also writes to). Without Redis the gate fails open: signature + exp are still enforced, but `LogoutAll` propagation falls back to natural expiry.

</details>

<details>
<summary><strong>Architecture &amp; internals</strong></summary>

### Layering

```
vendidit/auth-server-laravel       this package — Guard / middleware / Facade / Blade
        ↓
vendidit/auth-server-php           framework-agnostic core — AuthClient, Flows,
                                   JwtValidator, HttpTransport, exception hierarchy
        ↓
vendidit/auth-server (Go)          the identity service (HTTP / Postgres / Redis)
```

### Request flow

```
HTTP request → VenJwtGuard::user()
    ├─ extract Bearer (or vauth_session_access cookie)
    ├─ AuthClient::validateToken — local HS256 + revocation gate
    │     no network call on success
    ├─ Pattern B: UserProvider::retrieveById($principal->id) → Eloquent model
    │   Pattern A: VenAuthUser::fromPrincipal($principal)
    └─ AuthClient::setCurrentPrincipal — so HasVenAuth trait sees it
```

### Why the principal lives on the AuthClient

Laravel's `auth()->user()` returns an `Authenticatable` — could be your Eloquent model. Roles + permissions come from the JWT, not the DB. The `HasVenAuth` trait reads them from the request-scoped principal on the AuthClient. That keeps your schema untouched and gives you `$user->hasRole('seller')` everywhere without an extra column.

### Refresh + retry

`VenAuth::authenticatedRequest()` issues an auth-server-side call (e.g. `/auth/me`) with the current access token; on 401 it does one refresh + one retry.

### CSRF + cookie mode

When `session_mode=cookie`, the package writes two HttpOnly cookies (`vauth_session` for the refresh, `vauth_session_access` for the access token). State-changing requests must carry the `X-CSRF-Token` header matching the per-session token.

### Refresh rotation mutex

In multi-replica / multi-tab setups, concurrent refreshes against the same refresh token trip the auth-server's family-reuse detector. The package uses a Redis SETNX lock on `vauth:refresh_lock:{user_id}` so only one replica rotates while the others wait briefly for the winner's tokens.

### Symmetry with the NestJS adapter

[`@vendidit/auth-server-nest`](../auth-server-nest) is the mirror-image adapter for TypeScript. Same architecture (thin glue over a vanilla core), same concepts (guards / middleware / decorators). See the NestJS README for the language-mirror reference.

</details>

<details>
<summary><strong>Testing the integration</strong></summary>

```bash
composer install
vendor/bin/phpunit
```

Feature tests use `orchestra/testbench` and cover Guard token resolution, all middleware variants, system_admin bypass, the Facade login path, and the Pattern A `VenAuthUser` shape.

</details>

## SSO bridge (Filament / session apps)

Session-based stacks (Filament panels, classic Blade) keep their own
Eloquent user + Laravel session while federating authentication to the
auth-server — the bridge hydrates a local **shadow user** keyed to the
core user id (`ven_user_id`) and logs it into a normal session guard.
Password logins post to `SessionBridge::loginWithPassword()`; social
logins ride `GET /auth/vendidit/{provider}/redirect` →
`/auth/vendidit/callback` (PKCE end-to-end). Opt in with
`AUTH_BRIDGE_ENABLED=true` + a `ven_user_id` column.

Full guide — setup, Filament login-page override, multi-user-type
apps, custom resolvers: **[docs/SSO_BRIDGE.md](./docs/SSO_BRIDGE.md)**.

## Service-to-service (m2m)

Outbound machine tokens (`VenService::token()` /
`Http::withVenServiceToken()`) minted via the auth-server's
client_credentials grant and cached until expiry; inbound
machine-only routes via `->middleware('vauth.service_only:gsku:publish')`
(rejects user tokens, enforces scopes, exposes the `ServicePrincipal`
as the `ven_service` request attribute). Configure
`AUTH_M2M_CLIENT_ID` / `AUTH_M2M_CLIENT_SECRET`.

Full guide: **[docs/SERVICE_TOKENS.md](./docs/SERVICE_TOKENS.md)**.

## See also

- [`vendidit/auth-server-php`](../auth-server-php) — the framework-agnostic core this package wraps.
- [`@vendidit/auth-server`][auth-server] — the Go identity service.
- [`@vendidit/auth-server-nest`](../auth-server-nest) — the equivalent TypeScript adapter.

[auth-server]: https://github.com/Vendidit/auth-server
