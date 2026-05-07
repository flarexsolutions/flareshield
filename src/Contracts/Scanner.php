<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Threat;

/**
 * Contract every detection scanner must satisfy.
 *
 * Scanners are pure: they accept input + context and return zero-or-more
 * Threat objects. Any state must be derived from the configuration.
 */
interface Scanner
{
    /**
     * Stable string identifier (e.g. "heuristic", "role_override").
     */
    public function name(): string;

    /**
     * @return Threat[]
     */
    public function scan(string $input, ScanContext $context): array;
}
