<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * `vauth` — require an authenticated user. 401 (JSON) or 302 (redirect) on
 * failure depending on the request shape and optional `redirect` query.
 */
final class Authenticate
{
    public function handle(Request $request, Closure $next, ?string $redirect = null): Response
    {
        if (!auth()->check()) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'authentication required', [], $redirect);
        }
        return $next($request);
    }
}
