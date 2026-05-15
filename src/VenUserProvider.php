<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;

/**
 * UserProvider implementing both patterns from AUTH-PHP-LARAVEL-DESIGN §4.4:
 *
 *   Pattern A (stateless) — no model configured. Guard receives null and
 *   falls back to VenAuthUser::fromPrincipal(). No DB query.
 *
 *   Pattern B (composable) — Eloquent model configured. retrieveById() does
 *   a single find($id) and the consuming app's existing User model gains
 *   role/permission accessors via the HasVenAuth trait.
 */
final class VenUserProvider implements UserProvider
{
    public function __construct(private readonly ?string $modelClass = null)
    {
    }

    public function retrieveById($identifier): ?Authenticatable
    {
        if ($this->modelClass === null) {
            return null; // stateless mode
        }
        $model = $this->modelClass;
        if (!class_exists($model)) {
            return null;
        }
        $instance = $model::find($identifier);
        return $instance instanceof Authenticatable ? $instance : null;
    }

    public function retrieveByToken($identifier, $token): ?Authenticatable
    {
        return null; // no remember-me — auth-server owns sessions
    }

    public function updateRememberToken(Authenticatable $user, $token): void
    {
        // no-op
    }

    public function retrieveByCredentials(array $credentials): ?Authenticatable
    {
        return null; // credentials never check locally — VenAuth::login() proxies
    }

    public function validateCredentials(Authenticatable $user, array $credentials): bool
    {
        return false; // see retrieveByCredentials
    }

    public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false): void
    {
        // no-op — auth-server holds the hash
    }
}
