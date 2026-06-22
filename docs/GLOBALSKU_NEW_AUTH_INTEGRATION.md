# GlobalSKU — New Auth Integration (Vendidit auth-server via the Laravel SSO bridge)

**Status:** plan / design. Nothing in the GlobalSKU repo has been changed yet.
**Goal:** make the Vendidit Go **auth-server** (`new-auth.vendidit.com`) the single
authority for authentication, while GlobalSKU **keeps its existing `users` table**
(and everything hanging off it — roles, billing, affiliate, brand, CRM links) by
running them as **shadow users** linked to the auth-server identity.

This mirrors the pattern documented in [`SSO_BRIDGE.md`](./SSO_BRIDGE.md) and the
intended ClaimLeo integration. Read `SSO_BRIDGE.md` first — this doc is the
GlobalSKU-specific application of it.

> **Reference note.** ClaimLeo does **not** yet have the bridge wired in its
> repo (no `vendidit/auth-server-laravel` dependency on any branch as of this
> writing). The authoritative reference is therefore the bridge package itself
> (`new/auth/auth-server-laravel/`) and `SSO_BRIDGE.md`, not ClaimLeo's code.

---

## 1. TL;DR verdict

GlobalSKU is a **good fit** for the bridge with **one custom resolver** and a
few app-specific accommodations. It is a standard **Laravel 11.9 / PHP 8.2–8.3 /
Filament 3.2** app with session auth, bcrypt passwords, Spatie roles, and
Sanctum APIs — exactly the shape the bridge targets.

The real work is **not** the bridge wiring (that's ~5 small touches). It's:

1. A **custom `ResolvesShadowUser`** that respects GlobalSKU's user lifecycle
   (approval gate, soft deletes, Spatie role, affiliate/brand/signup context,
   billing fields, CRM sync idempotency).
2. An **existing-password migration strategy** on the auth-server side — the
   auth-server must be able to authenticate GlobalSKU's *current* users, whose
   bcrypt hashes live only in GlobalSKU's DB today (see §6, the crux).
3. A decision on GlobalSKU's **Facebook / LinkedIn** social logins, which the
   auth-server does not currently support (§6.3).

Web + Filament login moves first; **Sanctum API, native-app OAuth, and the
cross-domain `auth_bridge_tokens` flow stay as-is in Phase 1** and migrate in
later phases (§4).

---

## 2. Compatibility assessment

| Bridge requirement / assumption | GlobalSKU today | Fit |
|---|---|---|
| Laravel 10/11/12 | Laravel **11.9** | ✅ |
| PHP ≥ 8.1 | **8.2–8.3** | ✅ |
| Filament (login override) | **Filament 3.2** | ✅ |
| Session `web` guard, Eloquent `User` provider | `config/auth.php`: `web`→session→`users`→`App\Models\User` | ✅ |
| bcrypt passwords (portable hashes) | `'password' => 'hashed'` (bcrypt) | ✅ (matters for §6) |
| One link column on `users` (`ven_user_id`) | adds cleanly (BIGINT PK, `email` unique) | ✅ |
| Provision via the Eloquent model (boot hooks fire) | `User::creating/created` assigns `Demo User` role, sets approval, dispatches CRM sync | ✅ but must be handled deliberately (§5.5) |
| Single DB connection | single MySQL/SQLite | ✅ |
| Social providers owned centrally | GlobalSKU uses Socialite for **Google, Apple, Facebook, LinkedIn** | ⚠️ auth-server supports Google/Apple/Microsoft/GitHub/Custom — **not FB/LinkedIn** (§6.3) |
| Local users adopted by **email** | `email` unique, but **soft deletes** + per-provider `*_id` linking | ⚠️ resolver must handle trashed rows + email collisions (§5.5, §7) |
| auth-server owns credentials | GlobalSKU currently owns bcrypt creds | ⚠️ **password migration required** (§6) |

No blockers. The ⚠️ items are the work this doc scopes.

---

## 3. Target architecture

```
                         ┌─────────────────────────────┐
                         │  Vendidit auth-server (Go)   │  ← AUTHORITY
                         │  new-auth.vendidit.com        │
                         │  • credentials, 2FA, lockouts │
                         │  • social (Google/Apple/…)    │
                         │  • user pools / namespaces    │
                         │  • app: code "globalsku"      │
                         └───────────────┬───────────────┘
        HS256 JWT (local validate)       │  REST /api/v1/auth/*
                         ┌───────────────▼───────────────┐
                         │  GlobalSKU (Laravel/Filament)  │
   Filament login  ──►   │  SessionBridge + GlobalSkuShadowResolver │
                         │                                │
                         │  users table (KEPT):           │
                         │   id, email, password*,        │
                         │   ven_user_id  ← NEW link col  │
                         │   is_approved, role(Spatie),   │
                         │   stripe_id, affiliate_code,   │
                         │   brand_id, *_id (social),     │
                         │   deleted_at, twenty_crm_id …  │
                         └────────────────────────────────┘
   *password becomes an unusable random hash for federated users
```

**Ownership split after integration:**

| Concern | Owner |
|---|---|
| Credentials, password reset, 2FA, lockout, rate limiting | **auth-server** |
| Social login (Google/Apple…) | **auth-server** |
| Canonical user identity + email uniqueness (per namespace) | **auth-server** |
| Local user row, **roles/permissions (Spatie)**, **billing (Spark/Cashier/RevenueCat)**, approval gate, affiliate tree, brand, CRM links, scan credits | **GlobalSKU** (unchanged) |
| Web/Filament session | **GlobalSKU** (native session, shadow user) |

The auth-server is the authority for *who you are and whether you may log in*;
GlobalSKU remains the authority for *what you can do and what you've paid for*.

---

## 4. Scope & phasing

The bridge federates **end-user session login** (Filament web). It is **not**
service-to-service auth and does not, by itself, move token APIs. Phase it:

- **Phase 0 — auth-server prep (no GlobalSKU code):** register the `globalsku`
  app; decide namespaces; stand up the password-migration path (§6); add
  FB/LinkedIn if required (§6.3).
- **Phase 1 — web/Filament login via the bridge** (this doc's core). Password +
  Google/Apple SSO through the auth-server. Existing users adopted by email.
- **Phase 2 — Sanctum API + native-app OAuth.** Today these use GlobalSKU's
  Socialite + `auth_bridge_tokens` + `CrossDomainAuthController`. Migrate to the
  auth-server's token flow (`vendidit-jwt` guard for APIs; auth-server SSO for
  native). Keep `auth_bridge_tokens` until native clients are updated.
- **Phase 3 — retire GlobalSKU-local credentials.** Turn off local password
  reset + local Socialite once all users are federated.

Each phase is independently shippable. Ship Phase 0+1 first.

---

## 5. GlobalSKU changes (Phase 1) — on a feature branch + PR

> Do these in a `feature/ven-auth-bridge` branch in the GlobalSKU repo, behind
> the `AUTH_BRIDGE_ENABLED` flag so it can be merged dark and toggled per-env.

### 5.1 Composer

```bash
composer require vendidit/auth-server-laravel
```

The package auto-registers `VenAuthServiceProvider` (Laravel package discovery).
It depends on `vendidit/auth-server-php`. Both are currently `@dev` / path repos
in this workspace — GlobalSKU's `composer.json` will need a VCS/path repository
entry pointing at the published packages (GitHub Packages or a tagged release)
the same way other `vendidit/*` deps (`vendidit/tracker`,
`vendidit/laravel-twenty-crm`) are resolved.

### 5.2 Environment

```env
AUTH_SERVER_URL=https://new-auth.vendidit.com
AUTH_APP_CODE=globalsku
JWT_ACCESS_SECRET=<shared HS256 secret, ≥32 chars — identical to auth-server>
JWT_ISSUER=ven-auth
JWT_AUDIENCE=ven-platform

AUTH_BRIDGE_ENABLED=true
AUTH_BRIDGE_GUARD=web
AUTH_BRIDGE_USER_MODEL=App\Models\User
AUTH_BRIDGE_REDIRECT=/getting-started     # GlobalSKU's post-login landing
AUTH_BRIDGE_REDIRECT_FAILURE=/admin/login

# Revocation/token-version checks need a cache store (Redis recommended).
AUTH_CHECK_REVOCATION=true
AUTH_CHECK_TOKEN_VERSION=true
```

`.env` values for GlobalSKU live in the encrypted env files
(`.env.*.encrypted`); add the keys there per environment. `JWT_ACCESS_SECRET`
**must** match the auth-server's.

### 5.3 Config

```bash
php artisan vendor:publish --tag=vauth-config   # writes config/vauth.php
```

Set the bridge block (most via env above) and point `resolver` at the custom
class from §5.5:

```php
// config/vauth.php
'bridge' => [
    'enabled'       => env('AUTH_BRIDGE_ENABLED', false),
    'guard'         => env('AUTH_BRIDGE_GUARD', 'web'),
    'user_model'    => App\Models\User::class,
    'resolver'      => App\Auth\GlobalSkuShadowResolver::class,   // ← custom
    'id_column'     => 'ven_user_id',
    'create_missing'=> true,
    'route_prefix'  => 'auth/vendidit',
    'redirect_after_login' => env('AUTH_BRIDGE_REDIRECT', '/getting-started'),
],
```

### 5.4 Migration — the single link column

```php
// database/migrations/XXXX_XX_XX_add_ven_user_id_to_users.php
Schema::table('users', function (Blueprint $table) {
    $table->string('ven_user_id')->nullable()->unique()->after('id');
});
```

That is the entire schema footprint. Existing users keep all columns.

### 5.5 `User` model + the custom shadow resolver (the real work)

Add the trait (read-only helpers that read roles/permissions from the JWT
principal; they don't replace Spatie — see §8):

```php
// app/Models/User.php
use Vendidit\AuthServer\Laravel\Concerns\HasVenAuth;

class User extends Authenticatable implements FilamentUser
{
    use HasVenAuth;   // principal(), hasRole(), appCode(), isImpersonating(), …
    // ... existing traits unchanged (HasRoles, Billable, SoftDeletes, …)
    // add 'ven_user_id' to $fillable
}
```

GlobalSKU **must not** use the default `EmailShadowUserResolver` — it doesn't
know about soft deletes, the approval gate, or GlobalSKU's provisioning rules.
Bind a custom resolver:

```php
// app/Auth/GlobalSkuShadowResolver.php
namespace App\Auth;

use App\Models\User;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Laravel\Bridge\ResolvesShadowUser;
use Vendidit\AuthServer\Laravel\Bridge\ShadowUserDenied;

final class GlobalSkuShadowResolver implements ResolvesShadowUser
{
    public function resolve(UserPrincipal $p, array $user): Authenticatable
    {
        // 1) Already linked. withTrashed so a soft-deleted user isn't
        //    duplicated (email is UNIQUE → a fresh insert would throw).
        $local = User::withTrashed()->where('ven_user_id', $p->id)->first();

        // 2) Adopt an existing local user by email (case-insensitive).
        if (!$local) {
            $local = User::withTrashed()
                ->whereRaw('LOWER(email) = ?', [mb_strtolower($p->email)])
                ->first();
        }

        // 3) Soft-deleted? Decide policy. Safer default: deny (an admin
        //    deactivated them). Flip to ->restore() if reactivation is wanted.
        if ($local && $local->trashed()) {
            throw new ShadowUserDenied('This account has been deactivated.');
        }

        // 4) Provision a new shadow user. Going through `new User(...)->save()`
        //    fires GlobalSKU's model boot hooks → assigns the `Demo User` role,
        //    applies the approval default, and dispatches SyncUserToCrm. Keep
        //    that behavior; just set the link + an unusable password.
        if (!$local) {
            $local = new User([
                'email' => $p->email,
                'name'  => $p->displayName ?: trim($p->firstName.' '.$p->lastName),
                // optional: capture affiliate/brand/signup from session if the
                // federated signup originated on a GlobalSKU landing page.
            ]);
            $local->password = Hash::make(Str::random(40)); // local login dead
        }

        // 5) Stamp/refresh the link and persist.
        $local->ven_user_id = $p->id;
        $local->save();

        // 6) OPTIONAL role mapping: if the auth-server is the source of truth
        //    for org_admin/staff, sync Spatie here, e.g.
        //    $local->syncRoles($p->hasRole('org_admin') ? ['Admin'] : ['Demo User']);
        //    Otherwise leave GlobalSKU's roles untouched (recommended Phase 1).

        return $local;
    }
}
```

Key GlobalSKU-specific decisions baked into the resolver:

- **Soft deletes** (`deleted_at`): lookups use `withTrashed()` so a returning
  soft-deleted user is recognized (not re-inserted into a `UNIQUE(email)`
  collision). The default policy here **denies** deactivated accounts; switch to
  `restore()` if business wants reactivation-on-login.
- **Approval gate** (`is_approved`): provisioning through the model preserves
  GlobalSKU's existing default (prod = unapproved → `EnsureUserIsApproved`
  middleware still gates the panel). If federated users should skip approval,
  set `is_approved = true` in the resolver. **Decide deliberately** — today
  social/API signups auto-approve while web signups don't.
- **Spatie roles**: Phase 1 leaves roles GlobalSKU-owned (provisioning assigns
  `Demo User` via the model boot). Only sync from `$p->roles` if/when the
  auth-server becomes the role authority.
- **Billing / affiliate / brand / scan credits / CRM**: never overwritten on
  adopt (we only touch `ven_user_id`). On provision, the model's `created` hook
  fires `SyncUserToCrm` exactly once — idempotent, no double-sync.

### 5.6 Filament login override

```php
// app/Filament/Pages/Auth/VenLogin.php  (extends GlobalSKU's existing Login if customized)
class VenLogin extends \Filament\Pages\Auth\Login
{
    public function authenticate(): ?LoginResponse
    {
        $data = $this->form->getState();
        try {
            $user = app(\Vendidit\AuthServer\Laravel\Bridge\SessionBridge::class)
                ->loginWithPassword($data['email'], $data['password'], $data['remember'] ?? false);
        } catch (\Vendidit\AuthServer\Exceptions\InvalidCredentialsException) {
            $this->throwFailureValidationException();
        }
        if ($user === null) {            // requires_2fa
            $this->throwFailureValidationException(); // or render a TOTP step
        }
        session()->regenerate();
        return app(LoginResponse::class);
    }
}
```

```php
// app/Providers/Filament/AdminPanelProvider.php
->login(\App\Filament\Pages\Auth\VenLogin::class)
```

GlobalSKU's existing custom `LoginResponse` (mobile redirect, getting-started)
still runs — the bridge logs into the same `web` guard, so everything
downstream is unchanged.

### 5.7 Social buttons (auth-server-backed only)

```blade
<a href="{{ route('vauth.bridge.redirect', ['provider' => 'google', 'next' => '/getting-started']) }}">Continue with Google</a>
<a href="{{ route('vauth.bridge.redirect', ['provider' => 'apple',  'next' => '/getting-started']) }}">Continue with Apple</a>
```

Only render providers the auth-server has enabled (§6.3). The bridge auto-mounts
`GET /auth/vendidit/{provider}/redirect`, `GET /auth/vendidit/callback`,
`POST /auth/vendidit/logout` under the `web` group.

### 5.8 Disable local credential surfaces (Phase 3, after cutover)

Turn off GlobalSKU's local "forgot password" and local Socialite once users are
federated — the auth-server owns resets and social. Until then they can coexist
(provisioned shadow users have unusable local passwords, so local password login
simply fails for them).

---

## 6. Auth-server–side work (required)

### 6.1 Register the `globalsku` app

```jsonc
POST /api/v1/admin/apps        // system_admin
{
  "code": "globalsku",
  "allowed_redirect_urls": ["https://globalsku.com/auth/vendidit/callback"],
  "auto_grant_on_signup": true,
  "registration_namespace": "globalsku",
  "read_namespaces": ["default", "globalsku"],   // + "claimleo"/"wristleo" if shared identity is desired
  "allowed_auth_methods": ["password", "google", "apple"],
  "frontend_url": "https://globalsku.com"
}
```

**Namespace decision (see `auth-server/docs/USER_POOLS.md`):** if GlobalSKU
users should be a distinct identity pool, write new registrants to `globalsku`
and read from `["default","globalsku"]`. If GlobalSKU should share one identity
with other Vendidit apps (so `alice@x.com` is the same person everywhere), use
`default` for both. **This choice drives the migration in §6.2** — pick before
importing.

### 6.2 ⚠️ Existing-password migration (the crux)

> **Update (2026-06-22): the auth-server side of both strategies is now built.**
> See `auth-server/docs/GLOBALSKU_INTEGRATION_AUTH_SERVER_TASKS.md`. Both paths
> below now exist on the server; only the GlobalSKU-side export (A) or
> verify-endpoint (B) remain.

Today every GlobalSKU user's bcrypt hash lives **only in GlobalSKU's DB**. Once
the auth-server is the credential authority, it must be able to verify those
passwords. Two viable strategies:

- **(A) Bulk import (recommended).** Export `(email, bcrypt_hash, name)` from
  GlobalSKU and import into the auth-server's `globalsku` namespace. The
  auth-server uses bcrypt (cost 12) and hashes are portable, so **existing
  passwords keep working immediately** with no user-visible reset. **Built:**
  `POST /admin/users/bulk-import` (system_admin) stores pre-hashed passwords
  verbatim, idempotent by `(namespace, email)`, ≤500 rows/request, returning a
  per-row `{status, uid}`. From the PHP SDK: `$client->flows()->bulkImport($users,
  ['app_code' => 'globalsku'])`. The returned `uid`s backfill
  `users.ven_user_id` directly (no second `lookup` round-trip needed).
- **(B) Just-in-time legacy migration.** Mirror the existing Cognito
  auto-migrate pattern (`pkg/migration/`): on `/auth/login` for an unknown
  email, a **GlobalSKU `LegacyAuthProvider`** verifies the password against
  GlobalSKU's `users` table and, on success, creates the auth-server user with
  that password. **Built (server side):** a per-`app_code` provider registry
  (`WithLegacyAuthFor("globalsku", …)`) provisions migrated users into the
  app's write pool + namespace tags, and returns `LEGACY_MIGRATION_CONFLICT`
  (409) if the email already exists with different central creds. **Still
  needed on the GlobalSKU side:** a signed `verify-legacy-password` endpoint
  (preferred — no shared-DB coupling) that the provider calls; then register
  the provider in `auth-server/cmd/server/main.go`.

**Recommendation:** (A) bulk bcrypt import for the one-time cutover; fall back to
adopt-by-email for any stragglers who re-register. Both server paths are ready —
the remaining work is the GlobalSKU export / verify-endpoint.

### 6.3 Facebook / LinkedIn providers

GlobalSKU offers **Google, Apple, Facebook, LinkedIn** social login; the
auth-server's SSO now **fully implements Google, Apple, and Custom**
(`internal/auth/sso/`); Microsoft / GitHub are config-recognized but not yet
implemented. Decide per provider:

- **Google / Apple:** move to the auth-server (drop GlobalSKU Socialite for
  them). **Ready now** — Apple was completed 2026-06-22 (JWKS-verified id_token,
  ES256 `.p8` client secret, `form_post` + first-login name capture). Configure
  `SSO_APPLE_ENABLED`/`_CLIENT_ID` (Service ID)/`_TEAM_ID`/`_KEY_ID`/`_PRIVATE_KEY`
  on the auth-server and render the bridge's `apple` social button.
- **Facebook / LinkedIn:** either (a) **add them to the auth-server** (new
  provider adapters in `internal/auth/sso/` + `SSO_FACEBOOK_*` / `SSO_LINKEDIN_*`
  config — a moderate Go change), or (b) **keep GlobalSKU's Socialite** for
  FB/LinkedIn during transition and have those callbacks **provision into the
  auth-server** (call `/auth/register` with mode `register_or_login` and stamp
  `ven_user_id`). (b) is the lower-effort interim; (a) is the clean end-state.

---

## 7. Recommended bridge changes (small, optional)

The bridge is otherwise sufficient. Two enhancements would make GlobalSKU (and
any soft-deleting host) cleaner — do them in `auth-server-laravel`, not GlobalSKU:

1. **Soft-delete awareness in `EmailShadowUserResolver`.** Add opt-in config
   (`bridge.with_trashed` + `bridge.on_trashed` = `deny|restore|adopt`) so hosts
   with `SoftDeletes` don't have to hand-roll a resolver just for that. Today the
   default resolver would attempt a duplicate insert against `UNIQUE(email)` for
   a soft-deleted user. (GlobalSKU works around this with its custom resolver, so
   this is a nice-to-have, not a blocker.)
2. **Resolver provisioning hook.** An optional `bridge.on_provision` callback
   (passed the new model + principal before save) would let hosts set
   app-specific columns without replacing the whole resolver. Minor ergonomics.

No bridge change is *required* for GlobalSKU — the custom resolver covers it.

---

## 8. What GlobalSKU keeps owning (do not break)

- **Spatie roles/permissions** — `HasVenAuth::hasRole()` reads the JWT and is
  **additive**; it does not replace `HasRoles`. Filament authorization, policies,
  and `model_has_roles` keep working off the local DB in Phase 1.
- **Billing** — `stripe_id`, Spark/Cashier, RevenueCat. The resolver never
  touches these; subscription state stays intact across login.
- **Approval gate** (`is_approved` + `EnsureUserIsApproved`), **affiliate**
  (`affiliate_parent_id`/`affiliate_code`), **brand** (`brand_id`), **scan
  credits**, **CRM links** (`twenty_crm_id`) — all local, untouched on adopt.
- **Sanctum API**, **native-app OAuth deep-linking**, **`auth_bridge_tokens`
  cross-domain handoff** — out of Phase-1 scope; unchanged until Phase 2.

---

## 9. Risks & gotchas

- **No password migration ⇒ lockout.** §6.2 is gating. Sequence it before
  flipping `AUTH_BRIDGE_ENABLED=true` in any env with real users.
- **Soft-deleted email collision.** Without `withTrashed()` lookups, a returning
  deactivated user triggers a `UNIQUE(email)` insert failure. Handled by the
  custom resolver (§5.5).
- **Approval-gate parity.** Today web signup = unapproved, social/API = approved.
  Federated provisioning must pick one policy explicitly or behavior will drift.
- **Email uniqueness is per-namespace on the auth-server.** If `globalsku` and
  `default` both hold `alice@x.com`, they're *distinct* identities. The namespace
  choice (§6.1) determines whether GlobalSKU reuses shared identities or keeps
  its own pool — and whether bulk import targets `default` or `globalsku`.
- **2FA UX.** `loginWithPassword()` returns `null` when the auth-server demands a
  TOTP code; the Filament override must render a second step (or disable 2FA for
  `globalsku` via `allowed_auth_methods`).
- **Native app flows** must not be routed through the web bridge in Phase 1 —
  keep `SocialLoginController` + `auth_bridge_tokens` until Phase 2.
- **CRM double-sync.** Provisioning fires `SyncUserToCrm` once via the model
  hook; adopt-by-email does not re-create, so no duplicate sync. Verify the job
  is idempotent on `ven_user_id`.

---

## 10. Phased rollout + test checklist

**Phase 0 (auth-server):** register `globalsku`; choose namespace; implement &
run password import (§6.2A); decide FB/LinkedIn (§6.3).

**Phase 1 (GlobalSKU branch + PR):** §5.1–5.7 behind `AUTH_BRIDGE_ENABLED`.
Verify on staging:

- [ ] Existing user logs in with their **current** password → local user adopted,
      `ven_user_id` stamped, session + Filament panel work, roles/billing intact.
- [ ] Brand-new user (Google SSO) → provisioned, `Demo User` role assigned,
      approval default applied, CRM sync fired once.
- [ ] Soft-deleted user login → denied (or restored, per chosen policy) — **no**
      duplicate-email error.
- [ ] `is_approved=false` user → still gated by `EnsureUserIsApproved`.
- [ ] Subscription (`stripe_id`/RevenueCat) unchanged after federated login.
- [ ] Logout tears down both Laravel session and auth-server refresh chain.
- [ ] `auth()->user()->hasRole(...)` (Spatie) and Filament policies still pass.
- [ ] Sanctum API + native-app login untouched and working.

**Phase 2:** migrate Sanctum API to `vendidit-jwt`; native OAuth to auth-server.
**Phase 3:** disable local password reset + local Google/Apple Socialite.

---

## 11. Open decisions for the team

1. **Password migration:** bulk bcrypt import (§6.2A, recommended) vs JIT legacy
   verify (§6.2B). Requires an auth-server capability that likely needs building.
2. **Namespace:** shared `default` identity vs isolated `globalsku` pool (§6.1).
3. **Facebook / LinkedIn:** add to auth-server (§6.3a) vs keep Socialite interim
   (§6.3b) vs drop.
4. **Federated approval policy:** auto-approve federated users, or keep the
   existing web-signup approval gate? (§5.5, §9).
5. **Role authority:** keep Spatie GlobalSKU-owned (Phase 1) or sync from
   auth-server roles?
6. **Soft-deleted login:** deny vs reactivate-on-login (§5.5).

---

## 12. File pointers

**Bridge (this repo):**
- `docs/SSO_BRIDGE.md` — the general bridge contract (read first).
- `src/Bridge/SessionBridge.php` — `loginWithPassword`, `ssoRedirectUrl`,
  `completeSso`, `establish`, `logout`.
- `src/Bridge/ResolvesShadowUser.php` + `EmailShadowUserResolver.php` +
  `ShadowUserDenied.php` — the resolver contract GlobalSkuShadowResolver implements.
- `src/Concerns/HasVenAuth.php` — model trait (`principal/hasRole/appCode/…`).
- `config/vauth.php` — every config key (`bridge.*` block).
- `routes/bridge.php` — route names (`vauth.bridge.redirect|callback|logout`).
- `auth-server/docs/USER_POOLS.md` — namespace semantics for §6.1.

**GlobalSKU (reference only — do not edit until the Phase-1 branch):**
- `config/auth.php` — `web`→session→`users` guard.
- `app/Models/User.php` — fillable, casts, boot hooks (role/approval/CRM).
- `database/migrations/0001_01_01_000000_create_users_table.php` — base schema.
- `app/Filament/Pages/Auth/Login.php` — login page to override.
- `app/Providers/Filament/AdminPanelProvider.php` — panel `->login()`.
- `app/Http/Controllers/Auth/SocialLoginController.php` — current Socialite (FB/LinkedIn, native).
- `app/Http/Controllers/Api/CrossDomainAuthController.php` + `app/Models/AuthBridgeToken.php` — Phase-2 surfaces.
- `app/Http/Middleware/EnsureUserIsApproved.php` — approval gate to preserve.
```
