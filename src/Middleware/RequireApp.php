<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Rw3iss\AuthServer\AuthClient;
use Rw3iss\AuthServer\Domain\UserPrincipal;

/**
 * `vauth.app:my-app-code` — require the JWT to be scoped to a specific
 * registered consuming app (app_code claim). A token minted for app A
 * never authenticates against app B.
 */
final class RequireApp
{
    public function handle(Request $request, Closure $next, string $appCode): Response
    {
        $principal = app(AuthClient::class)->currentPrincipal();
        if (!$principal instanceof UserPrincipal) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required');
        }
        if ($principal->isSystemAdmin()) {
            return $next($request);
        }
        if ($principal->appCode === $appCode) {
            return $next($request);
        }
        return ResponseHelpers::forbidden(
            $request,
            'FORBIDDEN',
            "token not scoped to app {$appCode}",
            ['required_app' => $appCode, 'actual_app' => $principal->appCode],
        );
    }
}
