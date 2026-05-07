<?php

declare(strict_types=1);

namespace FlareX\FlareShield;

use FlareX\FlareShield\Contracts\AttackLogger;
use FlareX\FlareShield\Contracts\ToolPolicy;
use FlareX\FlareShield\Logging\DefaultAttackLogger;
use FlareX\FlareShield\Policies\ToolPermissionPolicy;
use FlareX\FlareShield\Validators\RagSanitizer;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Log\LogManager;
use Illuminate\Support\ServiceProvider;

class FlareShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/flareshield.php', 'flareshield');

        $this->app->singleton(ToolPolicy::class, function ($app) {
            return new ToolPermissionPolicy(
                (array) $app->make(Repository::class)->get('flareshield.tools', []),
            );
        });

        $this->app->singleton(RagSanitizer::class, function ($app) {
            return new RagSanitizer(
                (array) $app->make(Repository::class)->get('flareshield.rag', []),
            );
        });

        $this->app->singleton(AttackLogger::class, function ($app) {
            return new DefaultAttackLogger(
                $app->make(LogManager::class),
                $app->make(Repository::class),
            );
        });

        // Bind scanners with their portion of the config injected as $config.
        $scannerConfigKeys = [
            \FlareX\FlareShield\Scanners\HeuristicScanner::class => null, // gets full config
        ];

        $this->app->bind(\FlareX\FlareShield\Scanners\HeuristicScanner::class, function ($app) {
            $cfg = (array) $app->make(Repository::class)->get('flareshield', []);
            return new \FlareX\FlareShield\Scanners\HeuristicScanner([
                'denylist'  => $cfg['denylist']  ?? [],
                'allowlist' => $cfg['allowlist'] ?? [],
            ]);
        });

        // Other scanners are stateless – default constructor.
        foreach ([
            \FlareX\FlareShield\Scanners\RoleOverrideScanner::class,
            \FlareX\FlareShield\Scanners\SystemPromptLeakScanner::class,
            \FlareX\FlareShield\Scanners\EncodedPayloadScanner::class,
            \FlareX\FlareShield\Scanners\HtmlMarkdownScanner::class,
            \FlareX\FlareShield\Scanners\HiddenInstructionScanner::class,
            \FlareX\FlareShield\Scanners\IndirectInjectionScanner::class,
            \FlareX\FlareShield\Scanners\MultilingualScanner::class,
        ] as $scanner) {
            $this->app->bind($scanner, fn () => new $scanner());
        }

        $this->app->bind(\FlareX\FlareShield\Validators\OutputValidator::class, function ($app) {
            return new \FlareX\FlareShield\Validators\OutputValidator(
                (array) $app->make(Repository::class)->get('flareshield', []),
            );
        });

        $this->app->singleton(FlareShield::class, function ($app) {
            return new FlareShield(
                $app,
                $app->make(Dispatcher::class),
                $app->make(AttackLogger::class),
                (array) $app->make(Repository::class)->get('flareshield', []),
            );
        });

        $this->app->alias(FlareShield::class, 'flareshield');
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/flareshield.php' => config_path('flareshield.php'),
            ], 'flareshield-config');
        }

        // Register middleware aliases.
        $router = $this->app['router'] ?? null;
        if ($router && method_exists($router, 'aliasMiddleware')) {
            $router->aliasMiddleware('flareshield.prompt', \FlareX\FlareShield\Middleware\ProtectAiPrompt::class);
            $router->aliasMiddleware('flareshield.output', \FlareX\FlareShield\Middleware\ProtectAiOutput::class);
        }
    }

    public function provides(): array
    {
        return [
            FlareShield::class,
            'flareshield',
            ToolPolicy::class,
            AttackLogger::class,
            RagSanitizer::class,
        ];
    }
}
