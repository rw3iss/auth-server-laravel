<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\UserPrincipal;

/**
 * `vauth.no_imp` — refuse the request when the actor is impersonating.
 * Use for destructive ops where "admin acting as user" must not happen.
 */
final class RefuseUnderImpersonation
{
    public function handle(Request $request, Closure $next): Response
    {
        $principal = app(AuthClient::class)->currentPrincipal();
        if (!$principal instanceof UserPrincipal) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required');
        }
        if ($principal->isImpersonating()) {
            return ResponseHelpers::forbidden(
                $request,
                'IMPERSONATION_REFUSED',
                'this operation is refused under impersonation',
                ['impersonator_user_id' => $principal->impersonatorUserId],
            );
        }
        return $next($request);
    }
}
