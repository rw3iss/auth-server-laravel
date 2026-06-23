# SSO Bridge — federating a session-based Laravel app (Filament) to the Vendidit auth-server

The `vendidit-jwt` guard covers **token-model** surfaces (mobile APIs,
SPAs): the client holds a bearer token, the backend validates it
locally. Filament and classic Blade apps don't work that way — they're
**session**-based, with their own Eloquent user the framework expects
to exist. Making Filament stateless fights the framework.

The bridge resolves that tension: **the app federates authentication
to the auth-server but keeps its native session + Eloquent user.**
The auth-server owns credentials, social login, 2FA, lockouts, rate
limits, and the core user record (in the app's configured user pools);
the bridge hydrates a local **shadow user** keyed to the core user id
and logs it into an ordinary Laravel session guard. One auth-server,
one core user, two patterns by surface:

```
  Mobile API / SPA      →  pure tokens   (vendidit-jwt guard, no bridge)
  Filament / Blade web  →  SSO bridge    (session + shadow user)
```

---

## How a login flows

**Password** (the app's own login form stays):

```
form POST → SessionBridge::loginWithPassword(email, pw)
          → auth-server POST /auth/login (app_code attached)
          → tokens returned; access token validated LOCALLY (HS256)
          → ResolvesShadowUser maps the UserPrincipal → local Eloquent user
            (link by ven_user_id → adopt by email → provision)
          → session regenerated, Auth::guard(...)->login(localUser)
```

**Social SSO** (Google, Apple, … — providers live centrally on the
auth-server; Laravel stops owning Socialite):

```
GET /auth/vendidit/google/redirect ──► auth-server /auth/sso/url (PKCE challenge)
        ◄── 302 to provider
provider ──► GET /auth/vendidit/callback?code&state
        ──► /auth/sso/callback → {auth_code} → /auth/sso/exchange (verifier)
        ──► same shadow-user tail as password login
```

PKCE state + the auth-server token pair live in the **Laravel
session** (`Bridge\LaravelSessionStore`), so they survive the redirect
round-trip and the app can keep calling the auth-server on the user's
behalf afterwards (`AuthClient::authenticatedRequest()`).

**Logout** tears down both halves — the Laravel session *and* the
auth-server refresh chain (best-effort; a dead auth-server never traps
the user in a session).

---

## Setup

### 1. Register the app on the auth-server (once, system_admin)

```jsonc
POST /admin/apps
{
  "code": "claimleo",
  "allowed_redirect_urls": ["https://claimleo.com/auth/vendidit/callback"],
  "auto_grant_on_signup": true,
  // user pools — new users land in `default` AND get tagged `claimleo`;
  // existing default/wristleo users sign straight in (docs/USER_POOLS.md)
  "registration_namespaces": ["default", "claimleo"],
  "read_namespaces": ["default", "wristleo", "claimleo"]
}
```

### 2. Enable the bridge

```env
AUTH_SERVER_URL=https://new-auth.vendidit.com
AUTH_APP_CODE=claimleo
JWT_ACCESS_SECRET=<shared HS256 secret>

AUTH_BRIDGE_ENABLED=true
AUTH_BRIDGE_GUARD=web                  # session guard to log into
AUTH_BRIDGE_USER_MODEL=App\Models\User
AUTH_BRIDGE_REDIRECT=/admin            # post-login landing
```

### 3. Add the link column

```php
Schema::table('users', function (Blueprint $table) {
    $table->string('ven_user_id')->nullable()->unique()->after('id');
});
```

That's the entire schema footprint. Existing local users are
**adopted on first federated login** (matched by email, link stamped)
— no batch import required, though one can pre-link via the
auth-server's `POST /admin/users/lookup`.

### 4. Routes (mounted automatically when enabled)

```
GET  /auth/vendidit/{provider}/redirect    start social login (?next=/path)
GET  /auth/vendidit/callback               provider returns here
POST /auth/vendidit/logout                 dual logout
```

Prefix configurable via `vauth.bridge.route_prefix`.

---

## Filament integration

Filament's login page is a Livewire component — override its
`authenticate()` to call the bridge instead of the local DB. The
session, panel guards, and everything downstream stay stock:

```php
// app/Filament/Pages/Auth/VenLogin.php
class VenLogin extends \Filament\Pages\Auth\Login
{
    public function authenticate(): ?LoginResponse
    {
        $data = $this->form->getState();
        try {
            $user = app(SessionBridge::class)->loginWithPassword(
                email: $data['email'],
                password: $data['password'],
                remember: $data['remember'] ?? false,
            );
        } catch (InvalidCredentialsException) {
            $this->throwFailureValidationException();
        }
        if ($user === null) {
            // requires_2fa — surface a TOTP field and re-submit with
            // $twoFactorCode. (Or keep 2FA disabled per-app via the
            // auth-server's allowed_auth_methods.)
            $this->throwFailureValidationException();
        }
        session()->regenerate();
        return app(LoginResponse::class);
    }
}

// panel provider
->login(VenLogin::class)
```

Social buttons are plain anchors on that page:

```blade
<a href="{{ route('vauth.bridge.redirect', ['provider' => 'google', 'next' => '/admin']) }}">
    Continue with Google
</a>
```

### Multiple user types (ClaimLeo: staff `User` + `Homeowner`)

One bridge instance targets one guard + one model. The default
`app(SessionBridge::class)` is a single instance. For apps with several
session user types, declare each under `vauth.bridge.instances` and pull
them from `SessionBridgeFactory` instead of hand-constructing a bridge
(v0.7.0+) — each instance inherits any key it omits from the base
`vauth.bridge` config, and its `guard` defaults to the instance name:

```php
// config/vauth.php
'bridge' => [
    'enabled'    => true,
    'guard'      => 'web',                 // base / default instance
    'user_model' => App\Models\User::class,
    'instances'  => [
        'web'      => [],                  // inherits everything above
        'customer' => [
            'guard'                => 'customer',
            'user_model'           => App\Models\Homeowner::class,
            'resolver'             => App\Auth\HomeownerResolver::class, // optional
            'redirect_after_login' => '/home',
        ],
    ],
],
```

```php
$bridge = app(SessionBridgeFactory::class)->for('customer');
$user   = $bridge->loginWithPassword($email, $password);
// ->names() lists declared instances; ->has('customer') checks one.
```

Bridges are cached per name, so resolving the same instance twice returns
the same object. The single-bridge `app(SessionBridge::class)` path is
unchanged — the factory is purely additive.

You can still construct a bridge by hand when you don't want it in config:

```php
$homeBridge = new SessionBridge(
    client: app(AuthClient::class),
    resolver: new EmailShadowUserResolver(model: Homeowner::class),
    auth: app('auth'),
    session: session()->driver(),
    options: ['guard' => 'customer', 'redirect_after_login' => '/home'],
);
```

(Or implement `ResolvesShadowUser` once and route on
`$principal->roles` — e.g. staff roles → `User`, everyone else →
`Homeowner`.)

---

## Custom shadow-user mapping

The default `EmailShadowUserResolver` is link → adopt → provision.
When the app needs role mapping or denial rules, bind your own:

```php
// config/vauth.php → 'bridge' => ['resolver' => App\Auth\ClaimLeoResolver::class]
final class ClaimLeoResolver implements ResolvesShadowUser
{
    public function resolve(UserPrincipal $p, array $user): Authenticatable
    {
        $local = User::firstWhere('ven_user_id', $p->id)
              ?? User::whereRaw('LOWER(email) = ?', [strtolower($p->email)])->first();
        if (!$local) {
            $local = new User([
                'email' => $p->email,
                'name'  => trim($p->firstName . ' ' . $p->lastName),
                // central roles → ClaimLeo's role enum
                'role'  => $p->hasRole('org_admin') ? 'admin' : 'field',
            ]);
            $local->password = Hash::make(Str::random(40));
        }
        $local->ven_user_id = $p->id;
        $local->save();
        return $local;
    }
}
```

Throw `ShadowUserDenied` to refuse entry (e.g. staff apps where
provisioning is admin-only — set `bridge.create_missing=false` to get
this behavior from the default resolver).

### Soft-deleted users (v0.6.0)

If your model uses `SoftDeletes`, the default resolver handles it via config —
no custom resolver needed just for this:

```dotenv
AUTH_BRIDGE_WITH_TRASHED=true      # include soft-deleted rows in link/adopt lookups
AUTH_BRIDGE_ON_TRASHED=deny        # deny | restore | adopt
```

`deny` throws `ShadowUserDenied` (reason `deactivated`); `restore` un-deletes and
signs in; `adopt` signs in as-is. Without `with_trashed`, a returning
soft-deleted user would hit a `UNIQUE(email)` collision on re-provision.

`ShadowUserDenied::reason()` returns a stable code (`no_local_account` /
`deactivated`) so you can localize the message or route the denial.

### Getting the access token

The bridge keeps the logged-in user's auth-server access token in the session.
Forward it to a sibling Vendidit API (e.g. `vendidit/auction-sdk-php`) without an
extra hop:

```php
$token = \Vendidit\AuthServer\Laravel\Facades\VenAuth::accessToken(); // ?string
```

---

## Service-to-service is NOT this

Machine credentials (ClaimLeo → GlobalSKU "publish item") don't cross
this bridge — that's the OAuth2 client-credentials grant
(`Flows::clientCredentialsGrant()` against `/oauth/token`, minted via
`/admin/m2m-clients`). The bridge is strictly end-user identity
federation. Ship the marketplace integration on a service credential
first; migrate end-user identity as its own phase.

## Security notes

- The access token is validated **locally** (shared HS256 secret) —
  no network hop in `establish()`.
- Session id is **regenerated** on every federated login (fixation).
- SSO is **PKCE end-to-end**; the verifier never leaves the Laravel
  session, state payloads expire after 10 minutes and are consumed
  atomically.
- Provisioned shadow users get an **unusable random password** — local
  password login is dead for federated users by design. Keep the app's
  local "forgot password" off (the auth-server owns resets).
- `?next=` redirects are restricted to relative paths (open-redirect
  defense); the auth-server separately allowlists the callback URL.
