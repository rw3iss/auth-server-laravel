<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Bridge;

use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Container\Container;
use Vendidit\AuthServer\AuthClient;

/**
 * Builds a {@see SessionBridge} per named instance, so an app with several
 * session user-types (e.g. staff `web` + customer `customer`) federates each to
 * the auth-server without hand-constructing a bridge in every controller.
 *
 * Instances are declared under `vauth.bridge.instances` (keyed by name, which
 * defaults to the session guard); any key an instance omits falls back to the
 * base `vauth.bridge` config. The single-bridge `app(SessionBridge::class)`
 * path is unchanged — this is purely additive for the multi-guard case.
 *
 *   $bridge = app(SessionBridgeFactory::class)->for('customer');
 *   $user   = $bridge->loginWithPassword($email, $password);
 */
final class SessionBridgeFactory
{
    /** @var array<string, SessionBridge> */
    private array $cache = [];

    /**
     * @param array<string, array<string, mixed>> $instances `vauth.bridge.instances`
     * @param array<string, mixed>                 $defaults  base `vauth.bridge` config
     */
    public function __construct(
        private readonly Container $container,
        private readonly array $instances,
        private readonly array $defaults,
    ) {
    }

    /**
     * The bridge for a named instance (cached). Falls back to the base
     * `vauth.bridge` config for any unset key; an instance's guard defaults to
     * its own name when not given. An unknown name builds against the defaults
     * under that guard name — handy for guard-name-as-instance setups.
     */
    public function for(string $name): SessionBridge
    {
        if (isset($this->cache[$name])) {
            return $this->cache[$name];
        }
        $cfg = array_merge($this->defaults, $this->instances[$name] ?? []);
        $cfg['guard'] = $cfg['guard'] ?? $name;
        return $this->cache[$name] = $this->build($cfg);
    }

    /** Declared instance names (from config). */
    public function names(): array
    {
        return array_keys($this->instances);
    }

    /** Whether a named instance is declared in config. */
    public function has(string $name): bool
    {
        return isset($this->instances[$name]);
    }

    /** @param array<string, mixed> $cfg */
    private function build(array $cfg): SessionBridge
    {
        return new SessionBridge(
            client: $this->container->make(AuthClient::class),
            resolver: $this->makeResolver($cfg),
            auth: $this->container->make(AuthFactory::class),
            session: $this->container->make('session.store'),
            options: [
                'guard' => $cfg['guard'] ?? null,
                'remember' => (bool) ($cfg['remember'] ?? true),
                'redirect_after_login' => (string) ($cfg['redirect_after_login'] ?? '/'),
            ],
        );
    }

    /**
     * Build the resolver for an instance: a bound custom `resolver` class-string,
     * else a configured {@see EmailShadowUserResolver}. Mirrors the default
     * single-bridge resolver binding in the service provider.
     *
     * @param array<string, mixed> $cfg
     */
    private function makeResolver(array $cfg): ResolvesShadowUser
    {
        if (!empty($cfg['resolver'])) {
            return $this->container->make((string) $cfg['resolver']);
        }
        return new EmailShadowUserResolver(
            model: (string) ($cfg['user_model'] ?? 'App\\Models\\User'),
            idColumn: (string) ($cfg['id_column'] ?? 'ven_user_id'),
            emailColumn: (string) ($cfg['email_column'] ?? 'email'),
            nameColumn: isset($cfg['name_column']) && $cfg['name_column'] !== null ? (string) $cfg['name_column'] : null,
            createMissing: (bool) ($cfg['create_missing'] ?? true),
            setRandomPassword: (bool) ($cfg['set_random_password'] ?? true),
            withTrashed: (bool) ($cfg['with_trashed'] ?? false),
            onTrashed: (string) ($cfg['on_trashed'] ?? 'deny'),
        );
    }
}
