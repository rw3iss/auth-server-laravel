<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Laravel\Facades;

use Illuminate\Support\Facades\Facade;
use Rw3iss\AuthServer\AuthClient;

/**
 * @method static \Rw3iss\AuthServer\Domain\Principal|null currentPrincipal()
 * @method static \Rw3iss\AuthServer\Domain\UserPrincipal|null currentUser()
 * @method static \Rw3iss\AuthServer\Domain\Principal validateToken(string $jwt)
 * @method static \Rw3iss\AuthServer\Domain\Principal|null validateBearer(?string $header)
 * @method static bool isAuthenticated()
 * @method static \Rw3iss\AuthServer\Domain\AuthResponse login(string $email, string $password, array $opts = [])
 * @method static \Rw3iss\AuthServer\Domain\AuthResponse register(array $payload)
 * @method static \Rw3iss\AuthServer\Domain\AuthResponse refresh(?string $refreshToken = null, array $opts = [])
 * @method static void logout()
 * @method static void logoutAll()
 * @method static array<string,mixed> me(?string $accessToken = null)
 * @method static \Rw3iss\AuthServer\Flows flows()
 * @method static array<string,mixed> authenticatedRequest(string $method, string $path, ?array $body = null, array $headers = [])
 *
 * @see AuthClient
 */
final class VenAuth extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return AuthClient::class;
    }
}
