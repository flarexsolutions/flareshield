<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Events;

use FlareX\FlareShield\Support\ScanResult;

class ThreatDetected
{
    public function __construct(public readonly ScanResult $result) {}
}
