<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Bridge;

use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * Thrown by a {@see ResolvesShadowUser} when a federated identity
 * authenticated successfully at the auth-server but must not enter
 * THIS app — e.g. local provisioning is out-of-band
 * (`bridge.create_missing=false`) and no local user matches.
 *
 * The bridge controller turns this into a friendly login-page
 * redirect rather than a 500.
 */
final class ShadowUserDenied extends VenAuthException
{
    public function __construct(string $message = 'No local account is linked to this identity.')
    {
        parent::__construct($message, 403);
    }
}
