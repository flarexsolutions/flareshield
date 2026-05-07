# Extension Guide

FlareShield is built for replacement, not just configuration. Every moving
part is bound through the container.

## Custom Scanner

```php
use FlareX\FlareShield\Contracts\Scanner;
use FlareX\FlareShield\Support\{ScanContext, Severity, Threat};

final class PiiScanner implements Scanner
{
    public function name(): string { return 'pii'; }

    public function scan(string $input, ScanContext $ctx): array
    {
        $hits = [];
        if (preg_match_all('/\b\d{3}-\d{2}-\d{4}\b/', $input, $m)) {
            $hits[] = new Threat('pii_ssn', 'US SSN detected.', Severity::High, $this->name(), $m[0]);
        }
        return $hits;
    }
}
```

Register it:

```php
'scanners' => [
    \App\Security\PiiScanner::class,
    // ...defaults
],

'weights' => [
    'pii' => 30,
    // ...defaults
],
```

## Custom Risk Engine

```php
use FlareX\FlareShield\Contracts\RiskEngine;

class WeightedSumEngine implements RiskEngine { /* ... */ }

// AppServiceProvider::register()
$this->app->bind(RiskEngine::class, WeightedSumEngine::class);
```

## Custom Tool Policy

Bind `FlareX\FlareShield\Contracts\ToolPolicy`. You receive the tool name,
arguments and a `ScanContext` with user/session/IP — enough to enforce
arbitrary RBAC rules.

## Custom Logger

```php
$this->app->bind(\FlareX\FlareShield\Contracts\AttackLogger::class, MySiemForwarder::class);
```

## Listening to Events

```php
Event::listen(\FlareX\FlareShield\Events\ThreatDetected::class, function ($e) {
    \Laravel\Pulse\Facades\Pulse::record('flareshield_threat', $e->result->verdict)->count();
});
```
