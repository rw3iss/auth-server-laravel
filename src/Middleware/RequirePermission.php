<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Rw3iss\AuthServer\AuthClient;
use Rw3iss\AuthServer\Domain\UserPrincipal;

/**
 * `vauth.permission:orders:create` — require the named permission code.
 * `system_admin` bypasses.
 */
final class RequirePermission
{
    public function handle(Request $request, Closure $next, string $permission): Response
    {
        $principal = app(AuthClient::class)->currentPrincipal();
        if (!$principal instanceof UserPrincipal) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required');
        }
        if ($principal->isSystemAdmin() || $principal->hasPermission($permission)) {
            return $next($request);
        }
        return ResponseHelpers::forbidden(
            $request,
            'FORBIDDEN',
            "missing permission {$permission}",
            ['required' => $permission],
        );
    }
}
