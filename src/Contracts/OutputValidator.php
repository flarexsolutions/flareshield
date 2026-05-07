<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Threat;

/**
 * Validates AI-generated output before it is shown to the user.
 */
interface OutputValidator
{
    /**
     * @return Threat[]
     */
    public function validate(string $output, ScanContext $context): array;
}
