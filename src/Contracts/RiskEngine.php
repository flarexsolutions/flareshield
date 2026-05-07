<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Contracts;

use FlareX\FlareShield\Support\ScanResult;
use FlareX\FlareShield\Support\Threat;

/**
 * Aggregates threats into a single normalized risk score (0..100) and verdict.
 */
interface RiskEngine
{
    /**
     * @param Threat[] $threats
     */
    public function score(array $threats): int;

    /**
     * Return one of ScanResult::VERDICT_* based on score and configuration.
     */
    public function verdict(int $score): string;
}
