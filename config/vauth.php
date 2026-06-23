<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Connection
    |--------------------------------------------------------------------------
    */
    'base_url'                  => env('AUTH_SERVER_URL', 'http://localhost:8080'),
    'api_prefix'                => env('AUTH_SERVER_API_PREFIX', '/api/v1'),
    'app_code'                  => env('AUTH_APP_CODE'),
    'http_timeout_seconds'      => (int) env('AUTH_HTTP_TIMEOUT', 10),

    /*
    |--------------------------------------------------------------------------
    | JWT (local validation)
    |--------------------------------------------------------------------------
    | Shared with the Go auth-server. The previous slot supports zero-downtime
    | secret rotation per auth-server/CLAUDE.md gotcha #3.
    */
    'jwt_access_secret'         => env('JWT_ACCESS_SECRET'),
    'jwt_access_secret_previous'=> env('JWT_ACCESS_SECRET_PREVIOUS'),
    'jwt_issuer'                => env('JWT_ISSUER',   'ven-auth'),
    'jwt_audience'              => env('JWT_AUDIENCE', 'ven-platform'),
    'jwt_leeway_seconds'        => 30,

    /*
    |--------------------------------------------------------------------------
    | Revocation gate
    |--------------------------------------------------------------------------
    | When enabled, the package reads `auth:blacklist:{jti}` and
    | `auth:user_tv:{user_id}` (keys owned by the Go server) on every validate
    | so logout-all + per-token revocation propagate within the cache TTL.
    | Fails open when the cache store is unreachable.
    */
    'check_revocation'          => (bool) env('AUTH_CHECK_REVOCATION', true),
    'check_token_version'       => (bool) env('AUTH_CHECK_TOKEN_VERSION', true),
    'cache_store'               => env('AUTH_CACHE_STORE'), // null → default cache

    /*
    |--------------------------------------------------------------------------
    | Session / cookie mode
    |--------------------------------------------------------------------------
    */
    'session_mode'              => env('AUTH_SESSION_MODE', 'bearer'), // bearer|cookie
    'cookie_name'               => env('AUTH_COOKIE_NAME', 'vauth_session'),
    'cookie_domain'             => env('AUTH_COOKIE_DOMAIN'),
    'cookie_secure'             => (bool) env('AUTH_COOKIE_SECURE', true),
    'cookie_same_site'          => env('AUTH_COOKIE_SAME_SITE', 'Lax'),
    'csrf_header_name'          => env('AUTH_CSRF_HEADER', 'X-CSRF-Token'),
    'refresh_lock_ttl_seconds'  => (int) env('AUTH_REFRESH_LOCK_TTL', 10),

    /*
    |--------------------------------------------------------------------------
    | SSO
    |--------------------------------------------------------------------------
    */
    'sso_callback_url'          => env('AUTH_SSO_CALLBACK_URL'),
    'sso_pkce_enabled'          => (bool) env('AUTH_SSO_PKCE_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Scaffold routes
    |--------------------------------------------------------------------------
    | Off by default — apps usually already have /login forms. Setting this
    | true makes the service provider load routes/vauth.php on boot.
    */
    'scaffold_routes'           => (bool) env('AUTH_SCAFFOLD_ROUTES', false),

    /*
    |--------------------------------------------------------------------------
    | Service-to-service (m2m) credentials
    |--------------------------------------------------------------------------
    | OUTBOUND machine tokens for calling other Vendidit services
    | (OAuth2 client_credentials against the auth-server). Mint the
    | client via POST /admin/m2m-clients (system_admin) — the secret is
    | shown once; store it in your secret manager, never in VCS.
    | See docs/SERVICE_TOKENS.md. The INBOUND half is the
    | `vauth.service_only` middleware (no config needed — it validates
    | with the shared JWT secret above).
    */
    'service' => [
        'm2m_client_id'     => env('AUTH_M2M_CLIENT_ID', ''),
        'm2m_client_secret' => env('AUTH_M2M_CLIENT_SECRET', ''),
        // Space/comma-separated subset of the client's configured
        // scopes. Empty = the client's full scope set.
        'm2m_scopes'        => env('AUTH_M2M_SCOPES', ''),
        // Re-mint this many seconds before the token's real expiry.
        'token_ttl_margin'  => (int) env('AUTH_M2M_TTL_MARGIN', 60),
        // Cache store for the minted token. null → default store.
        'token_cache_store' => env('AUTH_M2M_CACHE_STORE'),
    ],

    /*
    |--------------------------------------------------------------------------
    | SSO bridge (session federation for Filament / Blade apps)
    |--------------------------------------------------------------------------
    | Lets a session-based app federate authentication to the auth-server
    | while keeping its own Eloquent user + Laravel session. The bridge
    | hydrates a local "shadow user" keyed to the core user id and logs it
    | into a normal session guard. See docs/SSO_BRIDGE.md.
    |
    | Off by default — pure-token APIs (the vendidit-jwt guard) don't
    | need any of this.
    */
    'bridge' => [
        'enabled'              => (bool) env('AUTH_BRIDGE_ENABLED', false),

        // Session guard to log the shadow user into. null = the app's
        // default guard. Apps with multiple user types (e.g. staff vs
        // customers) mount one bridge per guard — see docs.
        'guard'                => env('AUTH_BRIDGE_GUARD'),

        // Shadow-user resolution. Defaults to EmailShadowUserResolver
        // against `user_model`; point `resolver` at your own
        // ResolvesShadowUser implementation for role mapping / multiple
        // user types.
        'user_model'           => env('AUTH_BRIDGE_USER_MODEL', 'App\\Models\\User'),
        'resolver'             => null,
        'id_column'            => env('AUTH_BRIDGE_ID_COLUMN', 'ven_user_id'),
        'email_column'         => 'email',
        'name_column'          => 'name',          // null = don't touch a name column
        'create_missing'       => (bool) env('AUTH_BRIDGE_CREATE_MISSING', true),
        'set_random_password'  => true,            // satisfy NOT NULL password schemas

        // Soft-delete handling (models using the SoftDeletes trait). When
        // with_trashed is on, link/adopt lookups include soft-deleted rows so a
        // returning soft-deleted user is recognized instead of hitting a
        // UNIQUE(email) collision on re-provision. on_trashed: deny | restore | adopt.
        'with_trashed'         => (bool) env('AUTH_BRIDGE_WITH_TRASHED', false),
        'on_trashed'           => env('AUTH_BRIDGE_ON_TRASHED', 'deny'),

        // Routing.
        'route_prefix'         => env('AUTH_BRIDGE_ROUTE_PREFIX', 'auth/vendidit'),
        'redirect_after_login' => env('AUTH_BRIDGE_REDIRECT', '/'),
        'redirect_on_failure'  => env('AUTH_BRIDGE_REDIRECT_FAILURE', '/login'),
        'remember'             => true,

        // Multi-guard bridges. Apps with more than one session user-type
        // declare a named instance per guard; resolve via
        // app(SessionBridgeFactory::class)->for('<name>'). Each instance
        // inherits any key it omits from the base bridge config above. The
        // single-bridge app(SessionBridge::class) path is unaffected. Example:
        //   'instances' => [
        //       'web'      => ['guard' => 'web',      'user_model' => App\Models\User::class],
        //       'customer' => ['guard' => 'customer', 'user_model' => App\Models\Homeowner::class,
        //                      'resolver' => App\Auth\HomeownerResolver::class, 'redirect_after_login' => '/home'],
        //   ],
        'instances'            => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Master switch
    |--------------------------------------------------------------------------
    | Set false to put the package in offline mode — flow methods throw
    | OfflineModeException, read-state methods return null/false.
    */
    'enabled'                   => (bool) env('AUTH_ENABLED', true),

];
