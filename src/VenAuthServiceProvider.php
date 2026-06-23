<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Psr7\HttpFactory;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Psr\Log\LoggerInterface;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Cache\NullRevocationCache;
use Vendidit\AuthServer\Cache\PsrSimpleCacheRevocationCache;
use Vendidit\AuthServer\Config;
use Vendidit\AuthServer\Contracts\RevocationCache;
use Vendidit\AuthServer\Http\HttpTransport;
use Vendidit\AuthServer\Laravel\Middleware\Authenticate;
use Vendidit\AuthServer\Laravel\Middleware\RefuseUnderImpersonation;
use Vendidit\AuthServer\Laravel\Middleware\RequireApp;
use Vendidit\AuthServer\Laravel\Middleware\RequireOrgContext;
use Vendidit\AuthServer\Laravel\Middleware\RequirePermission;
use Vendidit\AuthServer\Laravel\Middleware\RequireRole;
use Vendidit\AuthServer\Sessions\InMemorySessionStore;
use Vendidit\AuthServer\Tokens\JwtValidator;
use Vendidit\AuthServer\Tokens\SystemClock;

/**
 * Registers everything the Laravel adapter exposes:
 *
 *   - The auth-php Config + AuthClient as container singletons.
 *   - The "vendidit-jwt" Guard + "vendidit" UserProvider with Auth::extend / Auth::provider.
 *   - Middleware aliases: vauth, vauth.role, vauth.permission, vauth.app,
 *     vauth.org, vauth.no_imp.
 *   - Blade directives: @vauth / @vguest / @vrole / @vperm / @vapp /
 *     @vimpersonating.
 *   - Publishable config (and scaffold routes when AUTH_SCAFFOLD_ROUTES=true).
 */
final class VenAuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/vauth.php', 'vauth');

        $this->app->singleton(Config::class, function ($app): Config {
            $c = $app['config']->get('vauth');
            return new Config(
                baseUrl: (string) $c['base_url'],
                apiPrefix: (string) $c['api_prefix'],
                appCode: $c['app_code'] !== null ? (string) $c['app_code'] : null,
                httpTimeoutSeconds: (int) $c['http_timeout_seconds'],
                jwtAccessSecret: $c['jwt_access_secret'] !== null ? (string) $c['jwt_access_secret'] : null,
                jwtAccessSecretPrevious: $c['jwt_access_secret_previous'] !== null ? (string) $c['jwt_access_secret_previous'] : null,
                jwtIssuer: (string) $c['jwt_issuer'],
                jwtAudience: (string) $c['jwt_audience'],
                jwtLeewaySeconds: (int) $c['jwt_leeway_seconds'],
                checkRevocation: (bool) $c['check_revocation'],
                checkTokenVersion: (bool) $c['check_token_version'],
                sessionMode: (string) $c['session_mode'],
                cookieName: (string) $c['cookie_name'],
                cookieDomain: $c['cookie_domain'] !== null ? (string) $c['cookie_domain'] : null,
                cookieSecure: (bool) $c['cookie_secure'],
                cookieSameSite: (string) $c['cookie_same_site'],
                csrfHeaderName: (string) $c['csrf_header_name'],
                refreshLockTtlSeconds: (int) $c['refresh_lock_ttl_seconds'],
                ssoCallbackUrl: $c['sso_callback_url'] !== null ? (string) $c['sso_callback_url'] : null,
                ssoPkceEnabled: (bool) $c['sso_pkce_enabled'],
                enabled: (bool) $c['enabled'],
            );
        });

        $this->app->singleton(RevocationCache::class, function ($app): RevocationCache {
            $config = $app[Config::class];
            if (!$config->checkRevocation && !$config->checkTokenVersion) {
                return new NullRevocationCache();
            }
            try {
                $store = $app['config']->get('vauth.cache_store') ?: null;
                $repo = Cache::store($store);
                return new PsrSimpleCacheRevocationCache(new LaravelCacheBridge($repo));
            } catch (\Throwable $e) {
                // Falling back to NullRevocationCache means revocation
                // checks pass open. Surface why — a typo in the
                // configured cache store, missing driver, or a perms
                // issue can otherwise be invisible in dev.
                try {
                    $app->make('log')->warning(
                        'vauth: revocation cache init failed, falling back to NullRevocationCache',
                        ['error' => $e->getMessage()],
                    );
                } catch (\Throwable) {
                    // If even the logger isn't bootable yet, swallow —
                    // there's nowhere safe to surface this. The fallback
                    // is still installed, so app startup continues.
                }
                return new NullRevocationCache();
            }
        });

        // SSO bridge (docs/SSO_BRIDGE.md). Bindings are registered
        // unconditionally (they're lazy — never resolved unless the
        // bridge is used); the `bridge.enabled` config is consulted at
        // RESOLUTION time, when the app's config is final. Only route
        // mounting (boot) is hard-gated on the flag.
        //
        // When enabled, the php package's SessionStore is backed by
        // Laravel's session so PKCE verifiers + the auth-server token
        // pair survive the social-login redirect round-trip — and the
        // SessionBridge can establish ordinary session-guard logins
        // from federated identities (Filament-compatible).
        $this->app->singleton(
            \Vendidit\AuthServer\Contracts\SessionStore::class,
            function ($app): \Vendidit\AuthServer\Contracts\SessionStore {
                if ((bool) $app['config']->get('vauth.bridge.enabled', false)) {
                    return new \Vendidit\AuthServer\Laravel\Bridge\LaravelSessionStore($app['session.store']);
                }
                // Bearer-API mode: preserve the pre-bridge behavior
                // (per-request in-memory store; no session dependency).
                return new InMemorySessionStore();
            },
        );

        $this->app->singleton(
            \Vendidit\AuthServer\Laravel\Bridge\ResolvesShadowUser::class,
            function ($app): \Vendidit\AuthServer\Laravel\Bridge\ResolvesShadowUser {
                $b = (array) $app['config']->get('vauth.bridge', []);
                if (!empty($b['resolver'])) {
                    return $app->make((string) $b['resolver']);
                }
                return new \Vendidit\AuthServer\Laravel\Bridge\EmailShadowUserResolver(
                    model: (string) ($b['user_model'] ?? 'App\\Models\\User'),
                    idColumn: (string) ($b['id_column'] ?? 'ven_user_id'),
                    emailColumn: (string) ($b['email_column'] ?? 'email'),
                    nameColumn: isset($b['name_column']) && $b['name_column'] !== null ? (string) $b['name_column'] : null,
                    createMissing: (bool) ($b['create_missing'] ?? true),
                    setRandomPassword: (bool) ($b['set_random_password'] ?? true),
                    withTrashed: (bool) ($b['with_trashed'] ?? false),
                    onTrashed: (string) ($b['on_trashed'] ?? 'deny'),
                );
            },
        );

        $this->app->singleton(
            \Vendidit\AuthServer\Laravel\Bridge\SessionBridge::class,
            function ($app): \Vendidit\AuthServer\Laravel\Bridge\SessionBridge {
                $b = (array) $app['config']->get('vauth.bridge', []);
                return new \Vendidit\AuthServer\Laravel\Bridge\SessionBridge(
                    client: $app->make(AuthClient::class),
                    resolver: $app->make(\Vendidit\AuthServer\Laravel\Bridge\ResolvesShadowUser::class),
                    auth: $app->make(AuthFactory::class),
                    session: $app['session.store'],
                    options: [
                        'guard' => $b['guard'] ?? null,
                        'remember' => (bool) ($b['remember'] ?? true),
                        'redirect_after_login' => (string) ($b['redirect_after_login'] ?? '/'),
                    ],
                );
            },
        );

        // Multi-guard bridges (vauth.bridge.instances). Additive: the single
        // SessionBridge binding above is unchanged. Resolve named bridges via
        // app(SessionBridgeFactory::class)->for('customer').
        $this->app->singleton(
            \Vendidit\AuthServer\Laravel\Bridge\SessionBridgeFactory::class,
            function ($app): \Vendidit\AuthServer\Laravel\Bridge\SessionBridgeFactory {
                $b = (array) $app['config']->get('vauth.bridge', []);
                return new \Vendidit\AuthServer\Laravel\Bridge\SessionBridgeFactory(
                    container: $app,
                    instances: (array) ($b['instances'] ?? []),
                    defaults: $b,
                );
            },
        );

        // Service-to-service: outbound m2m token minting + caching
        // (docs/SERVICE_TOKENS.md). Lazy — only resolved when an app
        // actually calls VenService::token() / the Http macro.
        $this->app->singleton(
            \Vendidit\AuthServer\Laravel\Service\ServiceTokenManager::class,
            function ($app): \Vendidit\AuthServer\Laravel\Service\ServiceTokenManager {
                $s = (array) $app['config']->get('vauth.service', []);
                $scopesRaw = (string) ($s['m2m_scopes'] ?? '');
                $scopes = array_values(array_filter(preg_split('/[\s,]+/', $scopesRaw) ?: []));
                return new \Vendidit\AuthServer\Laravel\Service\ServiceTokenManager(
                    client: $app->make(AuthClient::class),
                    cache: Cache::store(($s['token_cache_store'] ?? null) ?: null),
                    clientId: (string) ($s['m2m_client_id'] ?? ''),
                    clientSecret: (string) ($s['m2m_client_secret'] ?? ''),
                    scopes: $scopes,
                    ttlMarginSeconds: (int) ($s['token_ttl_margin'] ?? 60),
                );
            },
        );

        $this->app->singleton(AuthClient::class, function ($app): AuthClient {
            /** @var Config $config */
            $config = $app[Config::class];

            $logger = $app->bound(LoggerInterface::class)
                ? $app->make(LoggerInterface::class)
                : new \Psr\Log\NullLogger();

            $httpFactory = new HttpFactory();
            $guzzle = new GuzzleClient([
                'timeout' => $config->httpTimeoutSeconds,
                'http_errors' => false,
            ]);
            $transport = new HttpTransport(
                config: $config,
                http: $guzzle,
                requestFactory: $httpFactory,
                streamFactory: $httpFactory,
                logger: $logger,
            );

            $validator = new JwtValidator(
                accessSecret: $config->jwtAccessSecret ?? '',
                accessSecretPrevious: $config->jwtAccessSecretPrevious,
                issuer: $config->jwtIssuer,
                audience: $config->jwtAudience,
                leewaySeconds: $config->jwtLeewaySeconds,
                cache: $app->make(RevocationCache::class),
                checkRevocation: $config->checkRevocation,
                checkTokenVersion: $config->checkTokenVersion,
            );

            return new AuthClient(
                config: $config,
                transport: $transport,
                validator: $validator,
                session: $app->bound(\Vendidit\AuthServer\Contracts\SessionStore::class)
                    ? $app->make(\Vendidit\AuthServer\Contracts\SessionStore::class)
                    : new InMemorySessionStore(),
                clock: new SystemClock(),
                logger: $logger,
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__ . '/../config/vauth.php' => $this->app->configPath('vauth.php'),
        ], 'vauth-config');

        // Guard + UserProvider
        Auth::extend('vendidit-jwt', function ($app, $name, array $config) {
            /** @var UserProvider $provider */
            $provider = Auth::createUserProvider($config['provider'] ?? null);
            return new VenJwtGuard(
                $app->make(AuthClient::class),
                $provider,
                $app->make(Request::class),
            );
        });

        Auth::provider('vendidit', function ($app, array $config): UserProvider {
            $model = $config['model'] ?? null;
            return new VenUserProvider($model);
        });

        // Middleware aliases
        $router = $this->app['router'];
        $router->aliasMiddleware('vauth', Authenticate::class);
        $router->aliasMiddleware('vauth.role', RequireRole::class);
        $router->aliasMiddleware('vauth.permission', RequirePermission::class);
        $router->aliasMiddleware('vauth.app', RequireApp::class);
        $router->aliasMiddleware('vauth.org', RequireOrgContext::class);
        $router->aliasMiddleware('vauth.no_imp', RefuseUnderImpersonation::class);
        $router->aliasMiddleware('vauth.service_only', \Vendidit\AuthServer\Laravel\Middleware\RequireServiceToken::class);

        // Http::withVenServiceToken()->post(…) — outbound m2m sugar.
        if (class_exists(\Illuminate\Support\Facades\Http::class)) {
            \Illuminate\Support\Facades\Http::macro('withVenServiceToken', function () {
                return \Illuminate\Support\Facades\Http::withToken(
                    app(\Vendidit\AuthServer\Laravel\Service\ServiceTokenManager::class)->token(),
                );
            });
        }

        $this->registerBladeDirectives();

        if ($this->app['config']->get('vauth.scaffold_routes', false)) {
            $routesFile = __DIR__ . '/../routes/scaffold.php';
            if (file_exists($routesFile)) {
                Route::middleware('web')->group($routesFile);
            }
        }

        // SSO-bridge routes (redirect/callback/logout) — only when the
        // bridge is enabled. Mounted under `web` so the Laravel session
        // (PKCE state + the established login) is available.
        if ($this->app['config']->get('vauth.bridge.enabled', false)) {
            Route::middleware('web')
                ->prefix((string) $this->app['config']->get('vauth.bridge.route_prefix', 'auth/vendidit'))
                ->group(__DIR__ . '/../routes/bridge.php');
        }
    }

    private function registerBladeDirectives(): void
    {
        Blade::if('vauth', function () {
            return app(AuthClient::class)->isAuthenticated();
        });
        Blade::if('vguest', function () {
            return !app(AuthClient::class)->isAuthenticated();
        });
        Blade::if('vrole', function (string ...$codes) {
            $user = app(AuthClient::class)->currentUser();
            return $user !== null && $user->hasAnyRole(...$codes);
        });
        Blade::if('vperm', function (string $code) {
            $user = app(AuthClient::class)->currentUser();
            return $user !== null && $user->hasPermission($code);
        });
        Blade::if('vapp', function (string $code) {
            $user = app(AuthClient::class)->currentUser();
            return $user !== null && $user->appCode === $code;
        });
        Blade::if('vimpersonating', function () {
            $user = app(AuthClient::class)->currentUser();
            return $user !== null && $user->isImpersonating();
        });
    }
}
