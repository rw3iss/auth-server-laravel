<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * `vauth.org:{orgId}` (or `vauth.org` with the route param named `orgId`)
 * — require the token to carry an org context and (when an id is provided)
 * to match the targeted org.
 */
final class RequireOrgContext
{
    public function handle(Request $request, Closure $next, ?string $expected = null): Response
    {
        $principal = app(AuthClient::class)->currentPrincipal();
        if (!$principal instanceof UserPrincipal) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required');
        }
        if ($principal->orgId === null) {
            return ResponseHelpers::forbidden($request, 'FORBIDDEN', 'token has no organization context');
        }
        if ($principal->isSystemAdmin()) {
            return $next($request);
        }
        $expectedId = null;
        if ($expected !== null) {
            $expectedId = $request->route($expected) ?? $expected;
        }
        if ($expectedId !== null && $expectedId !== $principal->orgId) {
            return ResponseHelpers::forbidden(
                $request,
                'FORBIDDEN',
                'token scoped to a different organization',
                ['required_org' => $expectedId, 'actual_org' => $principal->orgId],
            );
        }
        return $next($request);
    }
}
