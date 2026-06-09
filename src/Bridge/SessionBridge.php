<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Bridge;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Session\Session;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\AuthResponse;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Exceptions\InvalidCredentialsException;

/**
 * The SSO bridge — lets a session-based Laravel app (Filament panels,
 * classic Blade) federate authentication to the central Vendidit
 * auth-server while keeping its own native session + Eloquent user.
 *
 * Pattern (AUTH-PHP-LARAVEL-DESIGN.md §3.11 + the hybrid-backend
 * decision): the auth-server owns credentials, social login, 2FA,
 * rate limiting, and the core user record (in the app's configured
 * user pools — e.g. claimleo writes `default`+`claimleo`); this
 * bridge hydrates a LOCAL shadow user keyed to the core user id and
 * logs it into the ordinary Laravel session guard. Filament never
 * knows the difference.
 *
 * Three entry points:
 *
 *   - {@see loginWithPassword()} — drop-in for a login form's
 *     authenticate step (e.g. a Filament Login page override). The
 *     form stays in the app; the credential check happens centrally.
 *   - {@see ssoRedirectUrl()} + {@see completeSso()} — the browser
 *     redirect flow for social providers (Google, Apple, …), PKCE
 *     end-to-end. Used by {@see \Vendidit\AuthServer\Laravel\Http\SsoBridgeController}.
 *   - {@see establish()} — the shared tail: decode the access token
 *     locally, resolve the shadow user, regenerate + log in.
 *
 * The auth-server token pair survives in the Laravel session (via
 * {@see LaravelSessionStore}) so the app can call the auth-server on
 * behalf of the user afterwards (profile edits, org switching, …).
 */
final class SessionBridge
{
    /**
     * @param array{
     *   guard?:string|null,
     *   remember?:bool,
     *   redirect_after_login?:string,
     * } $options
     */
    public function __construct(
        private readonly AuthClient $client,
        private readonly ResolvesShadowUser $resolver,
        private readonly AuthFactory $auth,
        private readonly Session $session,
        private readonly array $options = [],
    ) {
    }

    /**
     * Password login against the auth-server, then establish the local
     * session. Returns the logged-in local user, or `null` when the
     * account requires a TOTP code (`requires_2fa`) — re-call with
     * `$twoFactorCode` populated.
     *
     * @throws InvalidCredentialsException wrong email/password (or the
     *         user isn't in this app's read pools — indistinguishable
     *         by design)
     * @throws ShadowUserDenied no local account and provisioning is off
     */
    public function loginWithPassword(
        string $email,
        string $password,
        bool $remember = false,
        ?string $twoFactorCode = null,
    ): ?Authenticatable {
        $response = $this->client->login($email, $password, [
            'rememberMe' => $remember,
            'twoFactorCode' => $twoFactorCode,
        ]);
        if ($response->requiresTwoFactor) {
            return null;
        }
        return $this->establish($response, $remember);
    }

    /**
     * Begin the social-SSO redirect: asks the auth-server for the
     * provider auth URL (PKCE challenge attached; verifier parked in
     * the Laravel session), remembers the provider + post-login
     * destination, and returns the URL to redirect the browser to.
     */
    public function ssoRedirectUrl(string $provider, string $callbackUrl, ?string $next = null): string
    {
        $sso = $this->client->flows()->startSso($provider, $callbackUrl);
        // The provider round-trip loses request context — pin what the
        // callback needs onto the session, keyed by state.
        $this->session->put('vauth.bridge.' . $sso['state'], [
            'provider' => $provider,
            'next' => $next,
        ]);
        return $sso['auth_url'];
    }

    /**
     * Finish the social-SSO callback: exchange code+state (PKCE) for
     * tokens at the auth-server, then establish the local session.
     *
     * @return array{user:Authenticatable, next:string|null}
     */
    public function completeSso(string $code, string $state): array
    {
        $pinned = $this->session->pull('vauth.bridge.' . $state);
        $provider = is_array($pinned) ? (string) ($pinned['provider'] ?? '') : '';
        if ($provider === '') {
            throw new InvalidCredentialsException('SSO state unknown to this session — restart the login.');
        }
        $response = $this->client->flows()->completeSso($provider, $code, $state);
        $user = $this->establish($response, remember: true);
        return [
            'user' => $user,
            'next' => is_array($pinned) ? ($pinned['next'] ?? null) : null,
        ];
    }

    /**
     * Shared tail for every federated login: decode the access token
     * locally (HS256 — no extra network hop), hand the principal to
     * the shadow-user resolver, then rotate the session id and log the
     * local user into the configured guard.
     */
    public function establish(AuthResponse $response, bool $remember = false): Authenticatable
    {
        if ($response->tokens === null) {
            throw new InvalidCredentialsException('Federated login returned no tokens.');
        }
        $principal = $this->client->validateToken($response->tokens->accessToken);
        if (!$principal instanceof UserPrincipal) {
            throw new InvalidCredentialsException('Expected a user token, got a service principal.');
        }

        $local = $this->resolver->resolve($principal, $response->user ?? []);

        // Fixation defense — same as Laravel's own LoginController.
        $this->session->regenerate();

        $guard = $this->auth->guard($this->options['guard'] ?? null);
        // SessionGuard::login() — fires Laravel's standard Login event,
        // so listeners (last_login_at stamps, audit) keep working.
        $guard->login($local, $remember && ($this->options['remember'] ?? true));

        return $local;
    }

    /**
     * Log out both halves: the Laravel session guard AND the
     * auth-server refresh chain (best-effort — a dead auth-server
     * must not trap the user in a session).
     */
    public function logout(): void
    {
        try {
            $this->client->logout();
        } catch (\Throwable) {
            // Session teardown proceeds regardless.
        }
        $this->auth->guard($this->options['guard'] ?? null)->logout();
        $this->session->invalidate();
        $this->session->regenerateToken();
    }

    /** Default post-login destination (config `bridge.redirect_after_login`). */
    public function defaultRedirect(): string
    {
        return (string) ($this->options['redirect_after_login'] ?? '/');
    }
}
