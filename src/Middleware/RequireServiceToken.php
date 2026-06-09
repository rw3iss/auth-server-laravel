<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Domain\ServicePrincipal;
use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * `vauth.service_only` — the INBOUND half of service-to-service auth:
 * accept only machine credentials (service-principal tokens minted via
 * the auth-server's client_credentials grant), never end-user tokens.
 * Mirrors the Nest adapter's ServiceOnlyGuard.
 *
 * Optional middleware parameters are required scopes (ALL must be
 * present on the token). Colons inside scope codes are fine — Laravel
 * only splits the alias on the first ':' —
 *
 *   Route::post('/partner/publish', …)
 *       ->middleware('vauth.service_only:gsku:publish');
 *
 * On success the ServicePrincipal is exposed as the AuthClient's
 * current principal and as the `ven_service` request attribute:
 *
 *   $svc = $request->attributes->get('ven_service');  // ServicePrincipal
 *   $svc->serviceName; $svc->hasScope('gsku:publish');
 *
 * Failure shapes (JSON envelope via ResponseHelpers):
 *   401 UNAUTHENTICATED  — missing / invalid / expired bearer
 *   403 SERVICE_REQUIRED — a valid USER token (humans don't belong here)
 *   403 MISSING_SCOPE    — service token lacking a required scope
 */
final class RequireServiceToken
{
    public function __construct(private readonly AuthClient $client)
    {
    }

    public function handle(Request $request, Closure $next, string ...$scopes): Response
    {
        try {
            $principal = $this->client->validateBearer($request->header('Authorization'));
        } catch (VenAuthException $e) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'invalid or expired token');
        }
        if ($principal === null) {
            return ResponseHelpers::unauthorized($request, 'UNAUTHENTICATED', 'service authentication required');
        }
        if (!$principal instanceof ServicePrincipal) {
            // A perfectly valid USER token is still a 403 here — this
            // surface is machines-only by contract.
            return ResponseHelpers::forbidden($request, 'SERVICE_REQUIRED', 'this endpoint accepts service credentials only');
        }
        foreach ($scopes as $scope) {
            if (!$principal->hasScope($scope)) {
                return ResponseHelpers::forbidden($request, 'MISSING_SCOPE', 'service token is missing a required scope', [
                    'required' => $scope,
                ]);
            }
        }

        $this->client->setCurrentPrincipal($principal);
        $request->attributes->set('ven_service', $principal);

        return $next($request);
    }
}
