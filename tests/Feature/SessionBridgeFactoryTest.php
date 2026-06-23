<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Laravel\Tests\Feature;

use Illuminate\Contracts\Auth\Authenticatable;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Laravel\Bridge\ResolvesShadowUser;
use Vendidit\AuthServer\Laravel\Bridge\SessionBridge;
use Vendidit\AuthServer\Laravel\Bridge\SessionBridgeFactory;

/**
 * SessionBridgeFactory (docs/SSO_BRIDGE.md → Multiple user types): one bridge
 * per named instance for apps with several session user-types. Instances merge
 * over the base `vauth.bridge` config; the single-bridge path is untouched.
 */
final class SessionBridgeFactoryTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('vauth.bridge.enabled', true);
        $app['config']->set('vauth.bridge.guard', 'web');
        $app['config']->set('vauth.bridge.user_model', ShadowTestUser::class);
        $app['config']->set('vauth.bridge.instances', [
            'web'      => [],
            'customer' => [
                'guard'                => 'customer',
                'redirect_after_login' => '/home',
            ],
        ]);
    }

    public function test_factory_is_bound_in_the_container(): void
    {
        $this->assertInstanceOf(
            SessionBridgeFactory::class,
            $this->app->make(SessionBridgeFactory::class),
        );
    }

    public function test_builds_a_bridge_per_instance_and_caches_it(): void
    {
        $factory = $this->app->make(SessionBridgeFactory::class);

        $customer = $factory->for('customer');
        $this->assertInstanceOf(SessionBridge::class, $customer);
        // Cached: same instance back the second time.
        $this->assertSame($customer, $factory->for('customer'));
        // Distinct instances are distinct objects.
        $this->assertNotSame($customer, $factory->for('web'));
    }

    public function test_reports_declared_instance_names(): void
    {
        $factory = $this->app->make(SessionBridgeFactory::class);

        $this->assertEqualsCanonicalizing(['web', 'customer'], $factory->names());
        $this->assertTrue($factory->has('customer'));
        $this->assertFalse($factory->has('nope'));
    }

    public function test_unknown_name_builds_against_defaults_under_that_guard(): void
    {
        $factory = $this->app->make(SessionBridgeFactory::class);

        // No 'admin' instance declared — still builds (guard defaults to name).
        $this->assertInstanceOf(SessionBridge::class, $factory->for('admin'));
        $this->assertFalse($factory->has('admin'));
    }

    public function test_single_bridge_binding_still_resolves_independently(): void
    {
        // The additive factory must not disturb app(SessionBridge::class).
        $this->assertInstanceOf(SessionBridge::class, $this->app->make(SessionBridge::class));
    }

    public function test_custom_resolver_class_is_honored(): void
    {
        // A custom resolver is resolved out of the container — any
        // container-constructable ResolvesShadowUser works.
        $this->app['config']->set('vauth.bridge.instances.customer.resolver', StubFactoryResolver::class);

        $factory = $this->app->make(SessionBridgeFactory::class);
        $this->assertInstanceOf(SessionBridge::class, $factory->for('customer'));
    }
}

/** A no-arg resolver so the container can build it without bindings. */
final class StubFactoryResolver implements ResolvesShadowUser
{
    public function resolve(UserPrincipal $principal, array $user): Authenticatable
    {
        throw new \RuntimeException('not used in this test');
    }
}
