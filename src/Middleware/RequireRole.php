<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * `vauth.role:role_a,role_b` — require ANY of the listed roles.
 * `system_admin` always bypasses (matches auth-server's RBAC behaviour).
 */
final class RequireRole
{
    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $client = app(AuthClient::class);
        $principal = $client->currentPrincipal();
        if (!$principal instanceof UserPrincipal) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required');
        }
        if ($principal->isSystemAdmin()) {
            return $next($request);
        }
        if ($roles === [] || $principal->hasAnyRole(...$roles)) {
            return $next($request);
        }
        return ResponseHelpers::forbidden(
            $request,
            'FORBIDDEN',
            'missing required role',
            ['required_any' => array_values($roles)],
        );
    }
}
