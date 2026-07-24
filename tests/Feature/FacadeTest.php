<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Laravel\Tests\Feature;

use Rw3iss\AuthServer\Laravel\Facades\VenAuth;

final class FacadeTest extends TestCase
{
    public function test_login_via_facade_persists_tokens_and_returns_response(): void
    {
        $this->transport->on('POST', '/auth/login', [
            'user' => ['id' => 'u', 'email' => 'a@example.com'],
            'tokens' => [
                'access_token' => 'A',
                'refresh_token' => 'R',
                'token_type' => 'Bearer',
                'expires_in' => 900,
                'expires_at' => '2030-01-01T00:00:00Z',
            ],
            'roles' => ['org_manager'],
            'permissions' => [],
        ]);

        $resp = VenAuth::login('a@example.com', 'pw');

        $this->assertSame('A', $resp->tokens?->accessToken);
        $this->assertSame('test-app', $this->transport->calls[0]['body']['app_code']);
    }

    public function test_validate_bearer_via_facade(): void
    {
        $jwt = $this->makeAccessToken();
        $principal = VenAuth::validateBearer('Bearer ' . $jwt);
        $this->assertNotNull($principal);
        $this->assertSame('user-feat', $principal->id);
    }
}
