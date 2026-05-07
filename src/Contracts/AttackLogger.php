<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanResult;

interface AttackLogger
{
    public function record(ScanResult $result): void;
}
