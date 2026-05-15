<?php

declare(strict_types=1);

namespace Vendidit\Auth\Laravel\Facades;

use Illuminate\Support\Facades\Facade;
use Vendidit\Auth\AuthClient;

/**
 * @method static \Vendidit\Auth\Domain\Principal|null currentPrincipal()
 * @method static \Vendidit\Auth\Domain\UserPrincipal|null currentUser()
 * @method static \Vendidit\Auth\Domain\Principal validateToken(string $jwt)
 * @method static \Vendidit\Auth\Domain\Principal|null validateBearer(?string $header)
 * @method static bool isAuthenticated()
 * @method static \Vendidit\Auth\Domain\AuthResponse login(string $email, string $password, array $opts = [])
 * @method static \Vendidit\Auth\Domain\AuthResponse register(array $payload)
 * @method static \Vendidit\Auth\Domain\AuthResponse refresh(?string $refreshToken = null, array $opts = [])
 * @method static void logout()
 * @method static void logoutAll()
 * @method static array<string,mixed> me(?string $accessToken = null)
 * @method static \Vendidit\Auth\Flows flows()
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
