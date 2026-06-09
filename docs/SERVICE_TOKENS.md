# Service-to-service auth (m2m) — outbound tokens + the `service_only` gate

Machine credentials for one backend calling another — e.g. ClaimLeo →
GlobalSKU "publish item to marketplace". This is **not** end-user
identity (that's the [SSO bridge](./SSO_BRIDGE.md)); no human, no
session, no shadow user. It's the Laravel mirror of the Nest adapter's
`ServiceAuthClient` / `ServiceOnlyGuard`.

Backed by the auth-server's OAuth2 **client_credentials** grant:
an m2m client (id + secret + allowed scopes) is registered once by a
system_admin; the calling service exchanges the credential for a
short-lived **service token** (`token_type: "service"`, `scopes`
claim); the receiving service validates it locally (shared HS256
secret) and enforces scopes.

```
ClaimLeo                         auth-server                    GlobalSKU
   │ POST /oauth/token              │                               │
   │  {client_id, secret, scope}    │                               │
   ├───────────────────────────────►│                               │
   │  {access_token (15m), …}       │                               │
   │◄───────────────────────────────┤                               │
   │ POST /api/handoff-to-marketplace                               │
   │  Authorization: Bearer <service token>                         │
   ├───────────────────────────────────────────────────────────────►│
   │                                │   validate HS256 locally,     │
   │                                │   require token_type=service  │
   │                                │   + scope "gsku:publish"      │
```

## 1. Register the m2m client (once, system_admin)

```http
POST /admin/m2m-clients
{
  "client_id": "claimleo-svc",
  "name": "ClaimLeo backend",
  "scopes": ["gsku:publish", "gsku:accounts:provision"],
  "allowed_audiences": ["globalsku"]
}
```

The secret is returned **once** — store it in your secret manager.

## 2. Outbound: mint + attach tokens

```dotenv
AUTH_M2M_CLIENT_ID=claimleo-svc
AUTH_M2M_CLIENT_SECRET=<from registration>
AUTH_M2M_SCOPES="gsku:publish"      # optional; empty = full client scope set
```

```php
use Vendidit\AuthServer\Laravel\Facades\VenService;
use Illuminate\Support\Facades\Http;

// Sugar — registered Http macro:
$resp = Http::withVenServiceToken()
    ->post('https://globalsku.app/api/handoff-to-marketplace', $payload);

// Or explicitly:
$resp = Http::withToken(VenService::token())->post($url, $payload);

// After a downstream 401 (token revoked early), force a re-mint:
VenService::fresh();
```

Tokens are cached (`vauth:svc_token:{client_id}`) until
`expires_in − AUTH_M2M_TTL_MARGIN` (default 60s), so a busy app mints
at most once per expiry window.

## 3. Inbound: gate machine-only endpoints

```php
Route::post('/partner/publish', PublishController::class)
    ->middleware('vauth.service_only:gsku:publish');
```

- Validates the bearer **locally** (shared `JWT_ACCESS_SECRET`) — no
  network hop.
- Requires `token_type: "service"` — a valid **user** token gets
  `403 SERVICE_REQUIRED` (humans don't belong on partner endpoints).
- Every listed middleware parameter is a required scope (ALL must be
  present; colons in scope codes are fine) — missing one →
  `403 MISSING_SCOPE`.
- On success the `ServicePrincipal` is available:

```php
$svc = $request->attributes->get('ven_service');
$svc->id;            // client_id, e.g. "claimleo-svc"
$svc->serviceName;   // "ClaimLeo backend"
$svc->scopes;        // ["gsku:publish", …]
```

## Failure envelopes

| Status | `code` | When |
|---|---|---|
| 401 | `UNAUTHENTICATED` | missing / invalid / expired bearer |
| 403 | `SERVICE_REQUIRED` | a valid *user* token on a machine-only route |
| 403 | `MISSING_SCOPE` | service token lacking a required scope (`details.required`) |

## Notes

- Scopes are `resource:action` strings, the same convention as user
  permissions — but they live on the m2m client, not on roles.
- Rotation: register a second client (`claimleo-svc-2`), switch the
  env, soft-revoke the old one (`DELETE /admin/m2m-clients/{id}`).
  Outstanding tokens die within their 15m lifetime.
- `allowed_audiences` is advisory metadata today (the receiving
  service enforces scopes); treat it as documentation of intent.
