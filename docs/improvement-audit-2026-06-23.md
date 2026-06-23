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

## 5. Phase C — deferred (deserve a dedicated pass)

These are valuable but either large, behavior-shaping, or need a test harness;
not landed automatically:

- **S6 / S2(go):** centralize `ensureAppEntitlements` dispatch; the `Provider.ValidateIDToken`
  interface is inconsistent (Apple *does* use it — Google/FB/LinkedIn stub it). Worth
  a focused cleanup, but Apple's reliance makes a naive removal a regression.
- **S11/S14:** return a `provisioning` block (role granted, linked apps granted) in
  register/login responses + audit `app_provisioning.failed` — response-shape change.
- **S12:** integration tests for entitlement overrides + bulk-import provisioning
  (needs the real-Postgres harness).
- **L7:** VenJwtGuard request-freshness rewrite (Octane-sensitive — needs careful testing).
- **L6:** `ServiceTokenCache` interface extraction.
- **L8:** config-driven multi-guard `SessionBridgeFactory` (`bridge.instances`).
- **L11/L13/L15:** logout-all helper + CSRF/rate-limit + troubleshooting docs.

Recommend `/implement` or a writing-plans pass for the Phase C set.
