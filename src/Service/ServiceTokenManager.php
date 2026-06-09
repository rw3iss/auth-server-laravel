<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Service;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * Mint + cache machine-to-machine (service) access tokens for OUTBOUND
 * calls to other Vendidit services — the Laravel mirror of the Nest
 * adapter's ServiceAuthClient.
 *
 * Backed by the auth-server's OAuth2 client_credentials grant
 * (`POST /oauth/token`, migration 012's m2m_clients registry). The
 * minted token is a service principal (`token_type: "service"`) whose
 * `scopes` claim the RECEIVING service enforces — see the
 * `vauth.service_only` middleware for the inbound half.
 *
 * Usage:
 *
 *   $token = app(ServiceTokenManager::class)->token();   // or VenService::token()
 *   Http::withToken($token)->post('https://globalsku.app/api/…', $payload);
 *   // or the registered macro:
 *   Http::withVenServiceToken()->post('…');
 *
 * Tokens are cached in the configured Laravel cache store under
 * `vauth:svc_token:{client_id}` until `expires_in − ttl_margin`
 * seconds, so a busy app mints at most once per expiry window (the
 * auth-server's service tokens are short-lived — typically 15m).
 *
 * Credentials come from `config/vauth.php` → `service.*`
 * (AUTH_M2M_CLIENT_ID / AUTH_M2M_CLIENT_SECRET / AUTH_M2M_SCOPES).
 * The secret is minted once via `POST /admin/m2m-clients`
 * (system_admin) — see docs/SERVICE_TOKENS.md.
 */
final class ServiceTokenManager
{
    /**
     * @param list<string> $scopes empty = the client's full configured
     *                             scope set (server-side default)
     */
    public function __construct(
        private readonly AuthClient $client,
        private readonly CacheRepository $cache,
        private readonly string $clientId,
        private readonly string $clientSecret,
        private readonly array $scopes = [],
        private readonly int $ttlMarginSeconds = 60,
    ) {
    }

    /**
     * The current service access token — cached, re-minted when the
     * cache entry has expired (i.e. the token is within ttl_margin of
     * its own expiry).
     *
     * @throws VenAuthException when the grant fails (bad credentials,
     *         revoked client, auth-server unreachable)
     */
    public function token(): string
    {
        if ($this->clientId === '' || $this->clientSecret === '') {
            throw new \RuntimeException(
                'vauth: service token requested but AUTH_M2M_CLIENT_ID / AUTH_M2M_CLIENT_SECRET are not configured',
            );
        }
        $cached = $this->cache->get($this->cacheKey());
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }
        return $this->fresh();
    }

    /**
     * Force a re-mint (e.g. after a downstream 401 that suggests the
     * cached token was revoked early) and refresh the cache.
     */
    public function fresh(): string
    {
        $grant = $this->client->flows()->clientCredentialsGrant(
            $this->clientId,
            $this->clientSecret,
            $this->scopes,
        );
        $token = (string) ($grant['access_token'] ?? '');
        if ($token === '') {
            throw new \RuntimeException('vauth: /oauth/token returned no access_token');
        }

        $expiresIn = (int) ($grant['expires_in'] ?? 0);
        $ttl = max(1, $expiresIn - $this->ttlMarginSeconds);
        $this->cache->put($this->cacheKey(), $token, $ttl);

        return $token;
    }

    /** Drop the cached token (next call re-mints). */
    public function forget(): void
    {
        $this->cache->forget($this->cacheKey());
    }

    /** Convenience: the full `Authorization` header value. */
    public function authorizationHeader(): string
    {
        return 'Bearer ' . $this->token();
    }

    private function cacheKey(): string
    {
        return 'vauth:svc_token:' . $this->clientId;
    }
}
