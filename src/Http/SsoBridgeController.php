<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Http;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use Vendidit\AuthServer\Exceptions\VenAuthException;
use Vendidit\AuthServer\Laravel\Bridge\SessionBridge;
use Vendidit\AuthServer\Laravel\Bridge\ShadowUserDenied;

/**
 * HTTP face of the SSO bridge (social-login redirect flow). Routes
 * are mounted by VenAuthServiceProvider when `bridge.enabled` is on:
 *
 *   GET {prefix}/{provider}/redirect   → redirect()  — kick off
 *   GET {prefix}/callback              → callback()  — finish
 *
 * `{prefix}` defaults to `auth/vendidit` (config `bridge.route_prefix`).
 * Register `https://<app>{/prefix}/callback` in the app's
 * `allowed_redirect_urls` on the auth-server.
 *
 * Password logins don't pass through here — they go straight from the
 * app's own login form to {@see SessionBridge::loginWithPassword()}
 * (see docs/SSO_BRIDGE.md for the Filament page override).
 */
final class SsoBridgeController
{
    public function __construct(private readonly SessionBridge $bridge)
    {
    }

    /** Kick off: 302 the browser to the provider via the auth-server. */
    public function redirect(Request $request, string $provider): RedirectResponse
    {
        $callbackUrl = URL::route('vauth.bridge.callback');
        $next = $request->query('next');
        $authUrl = $this->bridge->ssoRedirectUrl(
            $provider,
            $callbackUrl,
            is_string($next) && str_starts_with($next, '/') ? $next : null,
        );
        return redirect()->away($authUrl);
    }

    /** Finish: exchange code+state, establish the local session. */
    public function callback(Request $request): RedirectResponse
    {
        $failure = (string) config('vauth.bridge.redirect_on_failure', '/login');

        // Provider-side denial (user hit "cancel", consent expired, …).
        if ($request->query('error') !== null) {
            return $this->fail($failure, (string) $request->query('error_description', 'Sign-in was cancelled.'));
        }

        $code = (string) $request->query('code', '');
        $state = (string) $request->query('state', '');
        if ($code === '' || $state === '') {
            return $this->fail($failure, 'Malformed sign-in callback.');
        }

        try {
            $result = $this->bridge->completeSso($code, $state);
        } catch (ShadowUserDenied $e) {
            return $this->fail($failure, $e->getMessage());
        } catch (VenAuthException $e) {
            return $this->fail($failure, 'Sign-in failed. Please try again.');
        }

        $next = $result['next'];
        return redirect(
            is_string($next) && $next !== '' ? $next : $this->bridge->defaultRedirect(),
        );
    }

    private function fail(string $to, string $message): RedirectResponse
    {
        // redirect() (not `new RedirectResponse`) so the session is
        // attached and ->with() flashing works.
        return redirect($to)->with('vauth_error', $message);
    }
}
