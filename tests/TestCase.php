<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Tests;

use FlareX\FlareShield\FlareShieldServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [FlareShieldServiceProvider::class];
    }

    protected function getPackageAliases($app): array
    {
        return [
            'FlareShield' => \FlareX\FlareShield\Facades\FlareShield::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('flareshield.level', 'balanced');
    }
}
