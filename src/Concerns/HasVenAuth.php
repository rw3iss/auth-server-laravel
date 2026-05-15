<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Concerns;

use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * Drop onto your existing App\Models\User to gain role/permission accessors
 * proxied to the request's principal. Used in Pattern B (composable) — see
 * AUTH-PHP-LARAVEL-DESIGN §4.4.
 *
 *   class User extends Authenticatable {
 *       use HasVenAuth;
 *   }
 *
 *   auth()->user()->hasRole('seller')   // ← reads from JWT, not DB
 */
trait HasVenAuth
{
    public function principal(): ?UserPrincipal
    {
        $p = app(AuthClient::class)->currentPrincipal();
        return $p instanceof UserPrincipal ? $p : null;
    }

    public function hasRole(string $code): bool
    {
        return $this->principal()?->hasRole($code) ?? false;
    }

    public function hasAnyRole(string ...$codes): bool
    {
        $p = $this->principal();
        return $p !== null && $p->hasAnyRole(...$codes);
    }

    public function hasPermission(string $code): bool
    {
        return $this->principal()?->hasPermission($code) ?? false;
    }

    public function orgId(): ?string
    {
        return $this->principal()?->orgId;
    }

    public function appCode(): ?string
    {
        return $this->principal()?->appCode;
    }

    public function isImpersonating(): bool
    {
        return $this->principal()?->isImpersonating() ?? false;
    }

    public function isSystemAdmin(): bool
    {
        return $this->principal()?->isSystemAdmin() ?? false;
    }
}
