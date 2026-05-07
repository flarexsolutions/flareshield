<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Events;

use FlareX\FlareShield\Support\ScanContext;

class ToolCallBlocked
{
    public function __construct(
        public readonly string $tool,
        public readonly array $arguments,
        public readonly ScanContext $context,
        public readonly string $reason,
    ) {}
}
