<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Tests\Feature;

use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Route;
use Vendidit\AuthServer\Domain\ServicePrincipal;
use Vendidit\AuthServer\Laravel\Service\ServiceTokenManager;

/**
 * Service-to-service auth (docs/SERVICE_TOKENS.md):
 *   - outbound: ServiceTokenManager mints via /oauth/token + caches
 *     until expiry-margin;
 *   - inbound: `vauth.service_only` accepts service principals with
 *     the required scopes and rejects user tokens.
 */
final class ServiceTokensTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('vauth.service.m2m_client_id', 'claimleo-svc');
        $app['config']->set('vauth.service.m2m_client_secret', 'shh-secret');
        $app['config']->set('vauth.service.m2m_scopes', 'gsku:publish gsku:accounts:provision');
    }

    /** A service-principal JWT as the auth-server would mint it. */
    private function makeServiceToken(array $scopes = ['gsku:publish'], array $extra = []): string
    {
        $now = time();
        $payload = array_merge([
            'iss' => 'ven-auth',
            'aud' => 'ven-platform',
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $now + 900,
            'jti' => 'jti-svc-' . bin2hex(random_bytes(4)),
            'sub' => 'claimleo-svc',
            'client_id' => 'claimleo-svc',
            'service_name' => 'ClaimLeo backend',
            'token_type' => 'service',
            'scopes' => $scopes,
        ], $extra);
        return JWT::encode($payload, self::SECRET, 'HS256');
    }

    /* ── outbound: ServiceTokenManager ───────────────────────────── */

    public function test_mints_and_caches_the_service_token(): void
    {
        $this->transport->on('POST', '/oauth/token', [
            'access_token' => 'svc-token-1',
            'token_type' => 'bearer',
            'expires_in' => 900,
        ]);

        $mgr = $this->app->make(ServiceTokenManager::class);

        $this->assertSame('svc-token-1', $mgr->token());
        // Second call served from cache — no second /oauth/token hit.
        $this->assertSame('svc-token-1', $mgr->token());
        $grantCalls = array_filter($this->transport->calls, fn ($c) => $c['path'] === '/oauth/token');
        $this->assertCount(1, $grantCalls);

        // Grant body carries credentials + the configured scope string.
        $body = array_values($grantCalls)[0]['body'];
        $this->assertSame('client_credentials', $body['grant_type']);
        $this->assertSame('claimleo-svc', $body['client_id']);
        $this->assertSame('gsku:publish gsku:accounts:provision', $body['scope']);
    }

    public function test_fresh_remints_and_replaces_cache(): void
    {
        $this->transport->on('POST', '/oauth/token', ['access_token' => 'svc-token-1', 'expires_in' => 900]);
        $this->transport->on('POST', '/oauth/token', ['access_token' => 'svc-token-2', 'expires_in' => 900]);

        $mgr = $this->app->make(ServiceTokenManager::class);
        $this->assertSame('svc-token-1', $mgr->token());
        $this->assertSame('svc-token-2', $mgr->fresh());
        $this->assertSame('svc-token-2', $mgr->token(), 'cache replaced by fresh()');
    }

    public function test_unconfigured_credentials_throw_a_clear_error(): void
    {
        $this->app['config']->set('vauth.service.m2m_client_id', '');
        $this->app->forgetInstance(ServiceTokenManager::class);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessageMatches('/AUTH_M2M_CLIENT_ID/');
        $this->app->make(ServiceTokenManager::class)->token();
    }

    /* ── inbound: vauth.service_only ─────────────────────────────── */

    private function partnerRoute(): void
    {
        Route::middleware('vauth.service_only:gsku:publish')->post('/partner/publish', function () {
            /** @var ServicePrincipal $svc */
            $svc = request()->attributes->get('ven_service');
            return ['ok' => true, 'service' => $svc->serviceName, 'scopes' => $svc->scopes];
        });
    }

    public function test_service_token_with_scope_passes(): void
    {
        $this->partnerRoute();
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $this->makeServiceToken()])
            ->postJson('/partner/publish');
        $resp->assertOk();
        $resp->assertJson(['ok' => true, 'service' => 'ClaimLeo backend']);
    }

    public function test_user_token_is_rejected_with_service_required(): void
    {
        $this->partnerRoute();
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $this->makeAccessToken()])
            ->postJson('/partner/publish');
        $resp->assertStatus(403);
        $resp->assertJson(['code' => 'SERVICE_REQUIRED']);
    }

    public function test_service_token_missing_scope_is_rejected(): void
    {
        $this->partnerRoute();
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $this->makeServiceToken(['other:scope'])])
            ->postJson('/partner/publish');
        $resp->assertStatus(403);
        $resp->assertJson(['code' => 'MISSING_SCOPE']);
    }

    public function test_missing_token_is_401(): void
    {
        $this->partnerRoute();
        $this->postJson('/partner/publish')->assertStatus(401);
    }
}
