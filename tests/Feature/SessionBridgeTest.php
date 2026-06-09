<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Tests\Feature;

use Illuminate\Foundation\Auth\User as BaseAuthUser;
use Illuminate\Support\Facades\Schema;
use Vendidit\AuthServer\Laravel\Bridge\SessionBridge;

/**
 * SSO bridge (docs/SSO_BRIDGE.md): federated logins against the
 * auth-server establish ordinary Laravel session-guard logins with a
 * local shadow user. Covers provisioning, adoption-by-email, the
 * social redirect/callback round-trip, and the 2FA interstitial.
 */
final class SessionBridgeTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        // The bridge routes run under the `web` group (EncryptCookies).
        $app['config']->set('app.key', 'base64:' . base64_encode(random_bytes(32)));

        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
        ]);

        // A session guard + eloquent provider for the shadow user —
        // exactly what a Filament panel would use.
        $app['config']->set('auth.guards.bridge_web', [
            'driver' => 'session',
            'provider' => 'shadow_users',
        ]);
        $app['config']->set('auth.providers.shadow_users', [
            'driver' => 'eloquent',
            'model' => ShadowTestUser::class,
        ]);

        $app['config']->set('vauth.bridge.enabled', true);
        $app['config']->set('vauth.bridge.guard', 'bridge_web');
        $app['config']->set('vauth.bridge.user_model', ShadowTestUser::class);
        $app['config']->set('vauth.bridge.redirect_after_login', '/dashboard');
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('shadow_users', function ($table) {
            $table->increments('id');
            $table->string('ven_user_id')->nullable()->unique();
            $table->string('email')->unique();
            $table->string('name')->nullable();
            $table->string('password')->nullable();
            $table->rememberToken();
            $table->timestamps();
        });
    }

    /** @return array<string,mixed> auth-server login/exchange response */
    private function authServerResponse(): array
    {
        return [
            'user' => [
                'id' => 'user-feat',
                'email' => 'feat@example.com',
                'first_name' => 'Feat',
                'last_name' => 'User',
            ],
            'tokens' => [
                'access_token' => $this->makeAccessToken([
                    'first_name' => 'Feat',
                    'last_name' => 'User',
                ]),
                'refresh_token' => 'refresh-1',
                'token_type' => 'bearer',
                'expires_in' => 900,
            ],
            'roles' => ['seller'],
            'permissions' => [],
        ];
    }

    public function test_password_login_provisions_shadow_user_and_establishes_session(): void
    {
        $this->transport->on('POST', '/auth/login', $this->authServerResponse());

        $bridge = $this->app->make(SessionBridge::class);
        $local = $bridge->loginWithPassword('feat@example.com', 'pw');

        $this->assertInstanceOf(ShadowTestUser::class, $local);
        $this->assertSame('user-feat', $local->ven_user_id);
        $this->assertSame('feat@example.com', $local->email);
        $this->assertSame('Feat User', $local->name);
        $this->assertNotNull($local->password, 'NOT NULL schemas get an unusable random password');
        $this->assertTrue(auth('bridge_web')->check());
        $this->assertSame($local->getKey(), auth('bridge_web')->id());
    }

    public function test_adopts_pre_existing_local_user_by_email(): void
    {
        $existing = ShadowTestUser::query()->forceCreate([
            'email' => 'feat@example.com',
            'name' => 'Pre Existing',
            'password' => 'legacy-hash',
        ]);
        $this->transport->on('POST', '/auth/login', $this->authServerResponse());

        $local = $this->app->make(SessionBridge::class)->loginWithPassword('feat@example.com', 'pw');

        $this->assertSame($existing->getKey(), $local->getKey(), 'no duplicate row');
        $this->assertSame('user-feat', $local->fresh()->ven_user_id, 'link stamped');
        $this->assertSame(1, ShadowTestUser::query()->count());
    }

    public function test_two_factor_interstitial_returns_null_without_session(): void
    {
        $this->transport->on('POST', '/auth/login', ['requires_2fa' => true]);

        $local = $this->app->make(SessionBridge::class)->loginWithPassword('feat@example.com', 'pw');

        $this->assertNull($local);
        $this->assertFalse(auth('bridge_web')->check());
    }

    public function test_social_sso_redirect_and_callback_round_trip(): void
    {
        $this->transport->on('POST', '/auth/sso/url', [
            'auth_url' => 'https://accounts.google.com/o/oauth2/auth?fake=1',
            'state' => 'state-1',
        ]);
        // PKCE branch: callback yields an auth_code, exchange yields tokens.
        $this->transport->on('POST', '/auth/sso/callback', ['auth_code' => 'ac-1', 'expires_in' => 60]);
        $this->transport->on('POST', '/auth/sso/exchange', $this->authServerResponse());

        // Step 1 — kick off. Controller 302s the browser to the provider.
        $resp = $this->get('/auth/vendidit/google/redirect?next=/claims');
        $resp->assertRedirect('https://accounts.google.com/o/oauth2/auth?fake=1');

        // Step 2 — provider lands back on the callback.
        $resp = $this->get('/auth/vendidit/callback?code=prov-code&state=state-1');
        $resp->assertRedirect('/claims');

        $this->assertTrue(auth('bridge_web')->check());
        $this->assertSame('user-feat', ShadowTestUser::query()->sole()->ven_user_id);
    }

    public function test_callback_with_unknown_state_fails_closed(): void
    {
        $resp = $this->get('/auth/vendidit/callback?code=x&state=never-issued');
        $resp->assertRedirect('/login');
        $this->assertFalse(auth('bridge_web')->check());
    }

    public function test_logout_tears_down_session_even_if_auth_server_is_down(): void
    {
        $this->transport->on('POST', '/auth/login', $this->authServerResponse());
        $bridge = $this->app->make(SessionBridge::class);
        $bridge->loginWithPassword('feat@example.com', 'pw');
        $this->assertTrue(auth('bridge_web')->check());

        // No /auth/logout stub registered → transport throws → bridge
        // must still clear the local session.
        $bridge->logout();
        $this->assertFalse(auth('bridge_web')->check());
    }
}

/** Minimal Eloquent Authenticatable standing in for an app's User/Homeowner. */
class ShadowTestUser extends BaseAuthUser
{
    protected $table = 'shadow_users';
    protected $guarded = [];
}
