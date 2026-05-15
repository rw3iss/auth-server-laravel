<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Middleware;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Helpers for emitting the standard auth-server error envelope from
 * middleware. JSON for API requests, redirect for browser requests with
 * the `redirect=` query param set.
 *
 * Envelope shape mirrors pkg/shared/errors.WriteAPIError:
 *   { "code": "FORBIDDEN", "message": "...", "details": {...} }
 */
final class ResponseHelpers
{
    public static function unauthorized(Request $request, string $code, string $message, array $details = [], ?string $redirect = null): Response
    {
        return self::respond($request, 401, $code, $message, $details, $redirect);
    }

    public static function forbidden(Request $request, string $code, string $message, array $details = []): Response
    {
        return self::respond($request, 403, $code, $message, $details, null);
    }

    private static function respond(Request $request, int $status, string $code, string $message, array $details, ?string $redirect): Response
    {
        if ($redirect !== null && !$request->expectsJson() && !$request->wantsJson()) {
            return new RedirectResponse($redirect);
        }
        return new JsonResponse([
            'code' => $code,
            'message' => $message,
            'details' => $details ?: new \stdClass(),
        ], $status);
    }
}
