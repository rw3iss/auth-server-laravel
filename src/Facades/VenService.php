<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Facades;

use Illuminate\Support\Facades\Facade;
use Vendidit\AuthServer\Laravel\Service\ServiceTokenManager;

/**
 * Facade over {@see ServiceTokenManager} — outbound m2m tokens.
 *
 * @method static string token()                 cached service access token
 * @method static string fresh()                 force re-mint + re-cache
 * @method static string authorizationHeader()   "Bearer <token>"
 * @method static void   forget()                drop the cached token
 *
 * @see ServiceTokenManager
 */
final class VenService extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return ServiceTokenManager::class;
    }
}
