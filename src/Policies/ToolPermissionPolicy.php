<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Policies;

use FlareX\FlareShield\Contracts\ToolPolicy;
use FlareX\FlareShield\Support\ScanContext;

/**
 * Default tool permission policy. Combines a per-tool allow list, deny list,
 * a default mode (allow/deny), and an explicit "requires confirmation" set.
 */
class ToolPermissionPolicy implements ToolPolicy
{
    public function __construct(protected array $config = [])
    {
    }

    public function authorize(string $tool, array $arguments, ScanContext $context): bool
    {
        $deny  = (array) ($this->config['deny']  ?? []);
        $allow = (array) ($this->config['allow'] ?? []);
        $mode  = (string) ($this->config['default_mode'] ?? 'deny');

        if ($this->matches($tool, $deny)) {
            return false;
        }

        if ($this->matches($tool, $allow)) {
            return true;
        }

        return $mode === 'allow';
    }

    public function requiresConfirmation(string $tool): bool
    {
        return $this->matches($tool, (array) ($this->config['require_confirmation'] ?? []));
    }

    private function matches(string $tool, array $list): bool
    {
        foreach ($list as $entry) {
            if ($entry === '*' || $entry === $tool) {
                return true;
            }
            // simple wildcard "namespace.*"
            if (str_ends_with($entry, '.*') && str_starts_with($tool, substr($entry, 0, -1))) {
                return true;
            }
        }

        return false;
    }
}
