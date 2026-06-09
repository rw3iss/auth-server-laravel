<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Bridge;

use Illuminate\Contracts\Session\Session;
use Vendidit\AuthServer\Contracts\SessionStore;
use Vendidit\AuthServer\Domain\TokenPair;

/**
 * SessionStore backed by Laravel's session — the piece that makes the
 * SSO bridge work across the browser redirect round-trip.
 *
 * The vanilla package's InMemorySessionStore lives and dies with a
 * single request, so PKCE verifiers written during `startSso()` would
 * be gone by the time the provider redirects back. Binding this store
 * (done automatically by VenAuthServiceProvider when the bridge is
 * enabled) persists:
 *
 *   - the auth-server token pair (`vauth.access` / `vauth.refresh`) —
 *     kept so the app can make authenticatedRequest() calls on behalf
 *     of the federated user after the Laravel session is established;
 *   - per-state SSO payloads (`vauth.sso.{state}`) with an expiry
 *     stamp, consumed atomically on callback.
 *
 * Laravel's session driver (cookie, redis, database) is the storage +
 * integrity layer; nothing here writes its own cookies.
 */
final class LaravelSessionStore implements SessionStore
{
    private const KEY_ACCESS = 'vauth.access';
    private const KEY_REFRESH = 'vauth.refresh';
    private const KEY_CSRF = 'vauth.csrf';
    private const KEY_SSO_PREFIX = 'vauth.sso.';

    public function __construct(private readonly Session $session)
    {
    }

    public function readAccessToken(): ?string
    {
        $v = $this->session->get(self::KEY_ACCESS);
        return is_string($v) && $v !== '' ? $v : null;
    }

    public function readRefreshToken(): ?string
    {
        $v = $this->session->get(self::KEY_REFRESH);
        return is_string($v) && $v !== '' ? $v : null;
    }

    public function writeTokens(TokenPair $tokens): void
    {
        $this->session->put(self::KEY_ACCESS, $tokens->accessToken);
        $this->session->put(self::KEY_REFRESH, $tokens->refreshToken);
    }

    public function clear(): void
    {
        $this->session->forget([self::KEY_ACCESS, self::KEY_REFRESH, self::KEY_CSRF]);
    }

    public function readCsrfToken(): ?string
    {
        $v = $this->session->get(self::KEY_CSRF);
        return is_string($v) && $v !== '' ? $v : null;
    }

    public function rotateCsrfToken(): string
    {
        $token = bin2hex(random_bytes(16));
        $this->session->put(self::KEY_CSRF, $token);
        return $token;
    }

    /** @return array<string,mixed>|null */
    public function readSsoState(string $state): ?array
    {
        $row = $this->session->get(self::KEY_SSO_PREFIX . $state);
        if (!is_array($row)) {
            return null;
        }
        if (isset($row['_expires_at']) && time() > (int) $row['_expires_at']) {
            $this->session->forget(self::KEY_SSO_PREFIX . $state);
            return null;
        }
        unset($row['_expires_at']);
        return $row;
    }

    /** @param array<string,mixed> $payload */
    public function writeSsoState(string $state, array $payload, int $ttlSeconds = 600): void
    {
        $payload['_expires_at'] = time() + $ttlSeconds;
        $this->session->put(self::KEY_SSO_PREFIX . $state, $payload);
    }

    public function consumeSsoState(string $state): ?array
    {
        $row = $this->readSsoState($state);
        $this->session->forget(self::KEY_SSO_PREFIX . $state);
        return $row;
    }
}
