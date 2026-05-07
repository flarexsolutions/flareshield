<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanContext;

/**
 * Authorizes (or denies) a tool invocation requested by an AI agent.
 */
interface ToolPolicy
{
    /**
     * @param array<string,mixed> $arguments
     */
    public function authorize(string $tool, array $arguments, ScanContext $context): bool;

    public function requiresConfirmation(string $tool): bool;
}
