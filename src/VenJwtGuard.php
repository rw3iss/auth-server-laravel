<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * Custom Guard reading the Bearer token from the incoming request and
 * validating it locally via auth-php's JwtValidator. Mirrors
 * AUTH-PHP-LARAVEL-DESIGN §4.3.
 *
 * Hot path:
 *   - extract Bearer header
 *   - AuthClient::validateBearer()
 *   - on success: hydrate user via UserProvider (Pattern B) or build a
 *     VenAuthUser (Pattern A)
 *
 * Tokens are accepted from the request only — refresh handling lives in
 * VenAuth facade / explicit middleware. Keeping the Guard side-effect-free
 * matches Laravel's "stateless guard" expectation.
 */
final class VenJwtGuard implements Guard
{
    private ?Authenticatable $user = null;
    private bool $resolved = false;
    private ?string $lastRequestFingerprint = null;

    public function __construct(
        private readonly AuthClient $client,
        private readonly UserProvider $provider,
        private readonly Request $request,
    ) {
    }

    /**
     * The Auth manager caches the Guard instance across requests in long-
     * lived processes (Octane, tests). Refresh resolved state whenever the
     * incoming Authorization header changes so we don't serve a stale
     * principal to a different request.
     */
    private function ensureFreshForCurrentRequest(): Request
    {
        // Prefer the live Request from the container — when the
        // application is reused across simulated requests in tests, the
        // injected Request becomes stale. In production each request has
        // its own process; this is essentially a no-op there.
        $current = $this->request;
        if (Container::getInstance()->bound('request')) {
            $bound = Container::getInstance()->make('request');
            if ($bound instanceof Request) {
                $current = $bound;
            }
        }
        $fingerprint = (string) $current->headers->get('Authorization') . '|'
            . (string) ($current->cookies->get($this->client->config->cookieName . '_access') ?? '');
        if ($fingerprint !== $this->lastRequestFingerprint) {
            $this->lastRequestFingerprint = $fingerprint;
            $this->resolved = false;
            $this->user = null;
        }
        return $current;
    }

    public function check(): bool
    {
        return $this->user() !== null;
    }

    public function guest(): bool
    {
        return !$this->check();
    }

    public function id(): null|int|string
    {
        $u = $this->user();
        return $u?->getAuthIdentifier();
    }

    public function user(): ?Authenticatable
    {
        $request = $this->ensureFreshForCurrentRequest();
        if ($this->resolved) {
            return $this->user;
        }
        $this->resolved = true;

        $token = $this->extractToken($request);
        if ($token === null) {
            $this->client->setCurrentPrincipal(null);
            return $this->user = null;
        }

        try {
            $principal = $this->client->validateToken($token);
        } catch (VenAuthException) {
            $this->client->setCurrentPrincipal(null);
            return $this->user = null;
        }

        if (!$principal instanceof UserPrincipal) {
            // ServicePrincipal — Laravel's Authenticatable contract is
            // user-shaped, so we don't surface service principals here.
            // Service callers should read $client->currentPrincipal()
            // directly via the Facade.
            return $this->user = null;
        }

        $hydrated = $this->provider->retrieveById($principal->id);
        if ($hydrated === null) {
            $hydrated = VenAuthUser::fromPrincipal($principal);
        }
        // Surface the principal to whoever needs it (HasVenAuth trait).
        $this->client->setCurrentPrincipal($principal);
        return $this->user = $hydrated;
    }

    public function validate(array $credentials = []): bool
    {
        return false; // never check credentials locally
    }

    public function hasUser(): bool
    {
        return $this->user !== null;
    }

    public function setUser(Authenticatable $user): static
    {
        $this->user = $user;
        $this->resolved = true;
        return $this;
    }

    private function extractToken(Request $request): ?string
    {
        $header = $request->headers->get('Authorization');
        if (is_string($header) && $header !== '') {
            if (preg_match('/^Bearer\s+(.+)$/i', $header, $m)) {
                return trim($m[1]);
            }
        }
        // Fallback: cookie-mode access token.
        $cookieName = $this->client->config->cookieName . '_access';
        $cookie = $request->cookies->get($cookieName);
        return is_string($cookie) && $cookie !== '' ? $cookie : null;
    }
}
