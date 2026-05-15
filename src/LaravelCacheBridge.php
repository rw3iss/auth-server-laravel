<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel;

use DateInterval;
use Illuminate\Contracts\Cache\Repository;
use Psr\SimpleCache\CacheInterface;

/**
 * Thin PSR-16 adapter over Illuminate\Contracts\Cache\Repository so
 * Vendidit\AuthServer\Cache\PsrSimpleCacheRevocationCache can read the same
 * Redis instance the Laravel app is already using.
 *
 * We only implement the methods auth-php needs (has, get); writes route
 * through to the repository but are not used by the package — the keys
 * the package reads (auth:blacklist:{jti}, auth:user_tv:{user_id}) are
 * owned by the Go server.
 */
final class LaravelCacheBridge implements CacheInterface
{
    public function __construct(private readonly Repository $repository)
    {
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->repository->get($key, $default);
    }

    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        if ($ttl === null) {
            return $this->repository->forever($key, $value);
        }
        $seconds = $this->ttlToSeconds($ttl);
        return $this->repository->put($key, $value, $seconds);
    }

    public function delete(string $key): bool
    {
        return $this->repository->forget($key);
    }

    public function clear(): bool
    {
        return $this->repository->clear();
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        $result = [];
        foreach ($keys as $key) {
            $result[$key] = $this->repository->get($key, $default);
        }
        return $result;
    }

    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        $ok = true;
        foreach ($values as $key => $value) {
            $ok = $this->set((string) $key, $value, $ttl) && $ok;
        }
        return $ok;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        $ok = true;
        foreach ($keys as $key) {
            $ok = $this->repository->forget($key) && $ok;
        }
        return $ok;
    }

    public function has(string $key): bool
    {
        return $this->repository->has($key);
    }

    private function ttlToSeconds(int|DateInterval $ttl): int
    {
        if (is_int($ttl)) {
            return $ttl;
        }
        $ref = new \DateTimeImmutable();
        return $ref->add($ttl)->getTimestamp() - $ref->getTimestamp();
    }
}
