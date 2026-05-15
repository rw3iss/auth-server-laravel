<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Tests\Feature;

use Illuminate\Support\Facades\Route;
use Vendidit\AuthServer\Laravel\VenAuthUser;

final class GuardTest extends TestCase
{
    public function test_guard_resolves_authenticated_user_from_bearer_token(): void
    {
        Route::middleware('vauth')->get('/whoami', function () {
            $user = auth()->user();
            return [
                'id' => $user?->getAuthIdentifier(),
                'is_ven_user' => $user instanceof VenAuthUser,
                'has_seller_role' => $user instanceof VenAuthUser && $user->hasRole('seller'),
            ];
        });

        $jwt = $this->makeAccessToken();
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->get('/whoami');
        $resp->assertOk();
        $resp->assertJson([
            'id' => 'user-feat',
            'is_ven_user' => true,
            'has_seller_role' => true,
        ]);
    }

    public function test_guard_returns_401_without_token(): void
    {
        Route::middleware('vauth')->get('/whoami', fn () => ['ok' => true]);

        $resp = $this->getJson('/whoami');
        $resp->assertStatus(401);
        $resp->assertJsonStructure(['code', 'message']);
    }

    public function test_guard_returns_401_with_invalid_token(): void
    {
        Route::middleware('vauth')->get('/whoami', fn () => ['ok' => true]);

        $resp = $this->withHeaders(['Authorization' => 'Bearer garbage.token.here'])->getJson('/whoami');
        $resp->assertStatus(401);
    }

    public function test_role_middleware_allows_matching_role(): void
    {
        Route::middleware(['vauth', 'vauth.role:seller'])->get('/sell', fn () => ['ok' => true]);

        $jwt = $this->makeAccessToken();
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->getJson('/sell');
        $resp->assertOk();
    }

    public function test_role_middleware_blocks_missing_role(): void
    {
        Route::middleware(['vauth', 'vauth.role:org_admin'])->get('/admin', fn () => ['ok' => true]);

        $jwt = $this->makeAccessToken(); // role = seller
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->getJson('/admin');
        $resp->assertStatus(403);
        $resp->assertJsonPath('code', 'FORBIDDEN');
    }

    public function test_system_admin_bypasses_role_middleware(): void
    {
        Route::middleware(['vauth', 'vauth.role:org_admin'])->get('/admin', fn () => ['ok' => true]);

        $jwt = $this->makeAccessToken(['roles' => ['system_admin']]);
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->getJson('/admin');
        $resp->assertOk();
    }

    public function test_permission_middleware_allows_matching_permission(): void
    {
        Route::middleware(['vauth', 'vauth.permission:orders:create'])->post('/orders', fn () => ['ok' => true]);

        $jwtOk = $this->makeAccessToken(['permissions' => ['orders:create']]);
        $this->withHeaders(['Authorization' => 'Bearer ' . $jwtOk])->postJson('/orders')->assertOk();
    }

    public function test_permission_middleware_blocks_missing_permission(): void
    {
        Route::middleware(['vauth', 'vauth.permission:orders:create'])->post('/orders', fn () => ['ok' => true]);

        $jwtNo = $this->makeAccessToken(['permissions' => ['orders:read']]);
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwtNo])->postJson('/orders');
        $resp->assertStatus(403);
        $resp->assertJsonPath('details.required', 'orders:create');
    }

    public function test_app_middleware_enforces_app_code(): void
    {
        Route::middleware(['vauth', 'vauth.app:marketplace-seller'])->get('/seller', fn () => ['ok' => true]);

        $jwt = $this->makeAccessToken(['app_code' => 'marketplace-buyer']);
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->getJson('/seller');
        $resp->assertStatus(403);
        $resp->assertJsonPath('details.required_app', 'marketplace-seller');
    }

    public function test_no_imp_middleware_blocks_impersonation(): void
    {
        Route::middleware(['vauth', 'vauth.no_imp'])->delete('/account', fn () => ['ok' => true]);

        $jwt = $this->makeAccessToken([
            'imp_uid' => 'admin-1',
            'imp_email' => 'admin@example.com',
        ]);
        $resp = $this->withHeaders(['Authorization' => 'Bearer ' . $jwt])->deleteJson('/account');
        $resp->assertStatus(403);
        $resp->assertJsonPath('code', 'IMPERSONATION_REFUSED');
    }
}
