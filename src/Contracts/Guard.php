<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\ScanResult;

interface Guard
{
    public function inspect(string $input, ?ScanContext $context = null): ScanResult;
}
