<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Vendidit\AuthServer\Laravel\Http\SsoBridgeController;

/**
 * SSO-bridge routes — mounted under the `web` middleware group with
 * prefix `config('vauth.bridge.route_prefix')` (default `auth/vendidit`)
 * by VenAuthServiceProvider when `bridge.enabled` is true.
 *
 *   GET  /{provider}/redirect   start social login (provider = google|apple|…)
 *   GET  /callback              provider round-trip lands here
 *   POST /logout                tear down both the Laravel session and
 *                               the auth-server refresh chain
 */
Route::get('/{provider}/redirect', [SsoBridgeController::class, 'redirect'])
    ->where('provider', '[a-z0-9_-]+')
    ->name('vauth.bridge.redirect');

Route::get('/callback', [SsoBridgeController::class, 'callback'])
    ->name('vauth.bridge.callback');

Route::post('/logout', function () {
    app(\Vendidit\AuthServer\Laravel\Bridge\SessionBridge::class)->logout();
    return redirect((string) config('vauth.bridge.redirect_on_failure', '/login'));
})->name('vauth.bridge.logout');
