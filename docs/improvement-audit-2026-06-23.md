# Improvement Audit — 2026-06-23

## 1. Summary

- **Scope:** `auth-server` (Go core) + `auth-server-laravel` (SSO bridge) and the
  downstream PHP/TS SDKs + auth-docs.
- **Working dirs:** `/home/rw3iss/Sites/ven/new/auth/{auth-server,auth-server-laravel}`.
- **Total findings:** 30 (auth-server 17 · auth-server-laravel 16, overlapping a few).
- **Disposition:** correctness + high-value DX fixes applied this pass (below);
  larger/riskier items deferred to Phase C.

The two full audits (every finding with file:line, problem, fix, risk) are the
input to this plan; this doc records the disposition.

## 2. Applied — auth-server (Go)

| # | Finding | Why | Risk |
|---|---|---|---|
| S5 | **RefreshTokens dropped app context** — refresh minted a token with no `app_id`/`app_code`. | App-scoped deployments lose app scope on every refresh. | med (JWT shape — additive) |
| S4 | **BulkImport didn't grant app membership** — imported users couldn't log in. | `ensureAppEntitlements` now runs on import when an app is resolved. | med |
| S1 | **SSOExchange (PKCE) skipped app provisioning** — first-contact PKCE users weren't tagged/granted. | `app_code` now rides in the auth_code; exchange provisions. | low |
| S8 | **`tagNamespaces` duplicated** across 4 files → `domain.ExcludeHomeNamespace` + test. | one home for the pure namespace-set op. | low |
| S15 | **No boot signal when AppService unwired** → warn at startup. | silent base-user-mode degradation. | low |

## 3. Applied — auth-server-laravel (+ auth-server-php)

| # | Finding | Why | Risk |
|---|---|---|---|
| L9 | **No clean access-token accessor** → `AuthClient::accessToken()` (php) + `VenAuth::accessToken()` + request attribute. | host apps need the token to call sibling APIs (auction SDK). | low (additive) |
| L2 | **SsoBridgeController swallowed errors** → log server-side + surface `ShadowUserDenied` reason. | blind SSO failures were undebuggable. | low |
| L3 | **`?next=` open-redirect** — `str_starts_with('/')` allowed `//host`. → strict relative-path validation. | open-redirect/phishing. | med |
| L5 | **`ShadowUserDenied` was a bare string** → reason codes (BC). | apps can route/localize denials. | low |
| L4 | **Default resolver broke on soft-deletes** → opt-in `bridge.with_trashed` + `bridge.on_trashed` (deny/restore/adopt). | hosts with SoftDeletes had to hand-roll a resolver (GlobalSKU did). | med |

## 4. Docs updated

- auth-docs `auth-server-laravel/sso-bridge`: soft-delete config, access-token
  accessor, 2FA re-submit example, error-surfacing behavior, multi-user note.
- auth-server-laravel `README.md` / `docs/SSO_BRIDGE.md`: same.
- auth-server `CLAUDE.md` + `docs/APP_REGISTRATION.md`: refresh app-context,
  bulk-import provisioning, linked-apps clarification.
- Versions bumped + platform release cut.

## 5. Phase C — status

Implemented in the Phase C pass (platform v0.7.0 — auth-server / auth-server-laravel
at 0.7.0):

- **L8 — DONE.** Config-driven multi-guard `SessionBridgeFactory` (`bridge.instances`).
  New `src/Bridge/SessionBridgeFactory.php` (builds + caches one `SessionBridge` per
  named instance; instances inherit omitted keys from base `vauth.bridge`, guard
  defaults to the instance name). Registered as a container singleton; `bridge.instances`
  config key added (default `[]`). Purely additive — `app(SessionBridge::class)` unchanged.
  Tests: `tests/Feature/SessionBridgeFactoryTest.php` (6). Docs: SSO_BRIDGE §Multiple
  user types + config row; auth-docs mirror updated.
- **S14 (audit half) — DONE.** `ensureAppEntitlements` now emits a
  `user.app_provisioning_failed` audit event on add-member / assign-role failure
  (`auth_entitlements.go` → `auditProvisioningFailed`). Best-effort provisioning was
  otherwise invisible beyond a warn log. (The S11 *response-shape* half — returning a
  `provisioning` block — was intentionally **not** done: it's a breaking response change.)
- **S12 (unit slice) — PARTIAL.** Added runnable unit tests that don't need the
  Postgres harness: `internal/domain/namespace_test.go` (`ExcludeHomeNamespace`) and
  `internal/auth/jwt/app_scope_test.go` (token-pair app_code carry on access + refresh —
  regression guard for the 0.6.0 refresh-app-scope fix). Full integration coverage of
  entitlement overrides + bulk-import provisioning still wants the real-Postgres harness.
- **L15 — DONE.** New `docs/TROUBLESHOOTING.md` (symptom-first: tokens, SSO bridge,
  m2m, offline mode). L13 (CSRF / rate-limit guidance) folded into it.

Still deferred (large / risky / low-value — recommend a writing-plans pass):

- **S6 / S2(go):** centralize `ensureAppEntitlements` dispatch; rationalize the
  `Provider.ValidateIDToken` interface (Apple uses it; Google/FB/LinkedIn stub it).
  Apple's reliance makes a naive removal a regression.
- **S11 (response half):** return a `provisioning` block in register/login responses —
  breaking response-shape change, needs client coordination.
- **L7:** VenJwtGuard request-freshness rewrite (Octane-sensitive — needs careful testing).
- **L6:** `ServiceTokenCache` interface extraction.
- **L11:** dedicated logout-all helper on the facade.
