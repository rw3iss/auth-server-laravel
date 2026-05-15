<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Support\Arrayable;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * In-memory Authenticatable backed by a UserPrincipal. Returned by
 * VenJwtGuard when no Eloquent model is configured ("Pattern A —
 * stateless" in the design doc). No DB query.
 *
 * @implements Arrayable<string,mixed>
 */
final class VenAuthUser implements Authenticatable, Arrayable
{
    public function __construct(public UserPrincipal $principal)
    {
    }

    public static function fromPrincipal(UserPrincipal $principal): self
    {
        return new self($principal);
    }

    public function getAuthIdentifier(): mixed
    {
        return $this->principal->id;
    }

    public function getAuthIdentifierName(): string
    {
        return 'id';
    }

    /** Auth-server holds the hash; we never store it locally. */
    public function getAuthPassword(): string
    {
        return '';
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getRememberToken(): string
    {
        return '';
    }

    public function setRememberToken($value): void
    {
        // no-op
    }

    public function getRememberTokenName(): string
    {
        return '';
    }

    /* -------- Principal accessors -------- */

    public function hasRole(string $code): bool
    {
        return $this->principal->hasRole($code);
    }

    public function hasAnyRole(string ...$codes): bool
    {
        return $this->principal->hasAnyRole(...$codes);
    }

    public function hasPermission(string $code): bool
    {
        return $this->principal->hasPermission($code);
    }

    public function isImpersonating(): bool
    {
        return $this->principal->isImpersonating();
    }

    public function isSystemAdmin(): bool
    {
        return $this->principal->isSystemAdmin();
    }

    public function orgId(): ?string
    {
        return $this->principal->orgId;
    }

    public function appCode(): ?string
    {
        return $this->principal->appCode;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'id' => $this->principal->id,
            'email' => $this->principal->email,
            'first_name' => $this->principal->firstName,
            'last_name' => $this->principal->lastName,
            'display_name' => $this->principal->displayName,
            'org_id' => $this->principal->orgId,
            'org_slug' => $this->principal->orgSlug,
            'app_code' => $this->principal->appCode,
            'roles' => $this->principal->roles,
            'permissions' => $this->principal->permissions,
            'is_impersonating' => $this->principal->isImpersonating(),
        ];
    }
}
