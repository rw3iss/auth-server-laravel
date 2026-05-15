<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Tests\Feature;

use Firebase\JWT\JWT;
use Orchestra\Testbench\TestCase as Orchestra;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Cache\NullRevocationCache;
use Vendidit\AuthServer\Config;
use Vendidit\AuthServer\Contracts\RevocationCache;
use Vendidit\AuthServer\Http\InMemoryTransport;
use Vendidit\AuthServer\Laravel\VenAuthServiceProvider;
use Vendidit\AuthServer\Sessions\InMemorySessionStore;
use Vendidit\AuthServer\Tokens\JwtValidator;
use Vendidit\AuthServer\Tokens\SystemClock;

abstract class TestCase extends Orchestra
{
    protected const SECRET = 'feature-test-shared-secret-must-be-long-enough';

    protected InMemoryTransport $transport;

    protected function getPackageProviders($app): array
    {
        return [VenAuthServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('vauth.base_url', 'http://auth.test');
        $app['config']->set('vauth.api_prefix', '/api/v1');
        $app['config']->set('vauth.jwt_access_secret', self::SECRET);
        $app['config']->set('vauth.app_code', 'test-app');
        $app['config']->set('vauth.check_revocation', false);
        $app['config']->set('vauth.check_token_version', false);

        // Tell the framework to use our Guard.
        $app['config']->set('auth.defaults.guard', 'web');
        $app['config']->set('auth.guards.web', [
            'driver' => 'vendidit-jwt',
            'provider' => 'users',
        ]);
        $app['config']->set('auth.providers.users', [
            'driver' => 'vendidit',
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->transport = new InMemoryTransport();

        // Override the AuthClient binding with one wired to InMemoryTransport
        // so feature tests never hit the network.
        $this->app->singleton(AuthClient::class, function (): AuthClient {
            $config = new Config(
                baseUrl: 'http://auth.test',
                appCode: 'test-app',
                jwtAccessSecret: self::SECRET,
                checkRevocation: false,
                checkTokenVersion: false,
            );
            $validator = new JwtValidator(
                accessSecret: self::SECRET,
                cache: new NullRevocationCache(),
            );
            return new AuthClient(
                config: $config,
                transport: $this->transport,
                validator: $validator,
                session: new InMemorySessionStore(),
                clock: new SystemClock(),
            );
        });
    }

    /** @param array<string,mixed> $extra */
    protected function makeAccessToken(array $extra = []): string
    {
        $now = time();
        $payload = array_merge([
            'iss' => 'ven-auth',
            'aud' => 'ven-platform',
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $now + 900,
            'jti' => 'jti-feature-' . bin2hex(random_bytes(4)),
            'sub' => 'user-feat',
            'uid' => 'user-feat',
            'email' => 'feat@example.com',
            'roles' => ['seller'],
            'permissions' => ['orders:create'],
            'token_type' => 'access',
            'app_code' => 'test-app',
            'tv' => 1,
        ], $extra);
        return JWT::encode($payload, self::SECRET, 'HS256');
    }
}
