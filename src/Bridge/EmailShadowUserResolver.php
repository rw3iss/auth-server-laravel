<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Bridge;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * Default {@see ResolvesShadowUser}: link-by-core-id, adopt-by-email,
 * provision-on-miss, against a single configured Eloquent model.
 *
 * Resolution order (idempotent):
 *
 *   1. `{$idColumn} = $principal->id`        → sync drift, return.
 *   2. `LOWER({$emailColumn}) = email`       → stamp the link, return.
 *      (Adopts pre-existing local accounts on first federated login —
 *      the Phase-B "import existing users" path needs no batch job.)
 *   3. create a fresh row (when `create_missing`), with an unusable
 *      random password when the schema requires one — local password
 *      login is dead for federated users by design.
 *
 * Column names + model come from `config/vauth.php` (`bridge.*`).
 * Apps with richer needs (role mapping into a local enum, multiple
 * user types, org gating) implement the interface themselves.
 */
final class EmailShadowUserResolver implements ResolvesShadowUser
{
    /**
     * @param class-string<Model> $model
     */
    public function __construct(
        private readonly string $model,
        private readonly string $idColumn = 'ven_user_id',
        private readonly string $emailColumn = 'email',
        private readonly ?string $nameColumn = 'name',
        private readonly bool $createMissing = true,
        private readonly bool $setRandomPassword = true,
    ) {
    }

    public function resolve(UserPrincipal $principal, array $user): Authenticatable
    {
        /** @var Model $model */
        $model = new $this->model();

        // 1. Already linked.
        $existing = $model->newQuery()->where($this->idColumn, $principal->id)->first();
        if ($existing instanceof Authenticatable) {
            $this->syncDrift($existing, $principal);
            return $existing;
        }

        // 2. Adopt by email.
        $byEmail = $model->newQuery()
            ->whereRaw("LOWER({$this->emailColumn}) = ?", [mb_strtolower($principal->email)])
            ->first();
        if ($byEmail instanceof Authenticatable) {
            $byEmail->forceFill([$this->idColumn => $principal->id])->save();
            return $byEmail;
        }

        // 3. Provision.
        if (!$this->createMissing) {
            throw new ShadowUserDenied();
        }
        $attrs = [
            $this->idColumn => $principal->id,
            $this->emailColumn => $principal->email,
        ];
        if ($this->nameColumn !== null) {
            $attrs[$this->nameColumn] = $this->displayName($principal);
        }
        if ($this->setRandomPassword) {
            // Satisfies NOT NULL password schemas without enabling local
            // password login (nobody knows this value).
            $attrs['password'] = Hash::make(Str::random(40));
        }
        $fresh = new $this->model();
        $fresh->forceFill($attrs)->save();
        return $fresh;
    }

    private function syncDrift(Authenticatable&Model $local, UserPrincipal $principal): void
    {
        $dirty = false;
        if (mb_strtolower((string) $local->getAttribute($this->emailColumn)) !== mb_strtolower($principal->email)) {
            $local->forceFill([$this->emailColumn => $principal->email]);
            $dirty = true;
        }
        if ($this->nameColumn !== null && (string) $local->getAttribute($this->nameColumn) === '') {
            $local->forceFill([$this->nameColumn => $this->displayName($principal)]);
            $dirty = true;
        }
        if ($dirty) {
            $local->save();
        }
    }

    private function displayName(UserPrincipal $p): string
    {
        if ($p->displayName !== null && $p->displayName !== '') {
            return $p->displayName;
        }
        $name = trim(($p->firstName ?? '') . ' ' . ($p->lastName ?? ''));
        return $name !== '' ? $name : $p->email;
    }
}
