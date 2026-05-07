<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Risk;

use FlareX\FlareShield\Contracts\RiskEngine;
use FlareX\FlareShield\Support\ScanResult;
use FlareX\FlareShield\Support\Threat;

/**
 * Default scoring strategy:
 *
 *  - Each threat contributes (severity_score * scanner_weight / 100).
 *  - Multiple threats from the same scanner are diminishing-returns combined
 *    using the noisy-OR formula: 1 - Π(1 - p_i).
 *  - Final score is clamped to [0, 100].
 *
 * The verdict is then derived from the configured thresholds for the active
 * security level.
 */
class DefaultRiskEngine implements RiskEngine
{
    public function __construct(
        protected array $weights,
        protected array $thresholds,
        protected string $level,
    ) {
    }

    public function score(array $threats): int
    {
        if ($threats === []) {
            return 0;
        }

        // Group by scanner -> noisy-OR within the group.
        $byScanner = [];
        foreach ($threats as $t) {
            /** @var Threat $t */
            $weight = (int) ($this->weights[$t->scanner] ?? 20);
            $p = ($t->severity->value / 100) * ($weight / 100);
            $byScanner[$t->scanner][] = max(0.0, min(1.0, $p));
        }

        // Combine all groups with noisy-OR as well.
        $combined = 0.0;
        $survival = 1.0;

        foreach ($byScanner as $probabilities) {
            $groupSurvival = 1.0;
            foreach ($probabilities as $p) {
                $groupSurvival *= (1 - $p);
            }
            $survival *= $groupSurvival;
        }

        $combined = (1 - $survival) * 100;

        return (int) round(max(0, min(100, $combined * 1.6))); // amplify slightly for usable ranges
    }

    public function verdict(int $score): string
    {
        $t = $this->thresholds[$this->level] ?? $this->thresholds['balanced'] ?? ['flag' => 40, 'block' => 70];

        if ($score >= (int) $t['block']) {
            return ScanResult::VERDICT_BLOCK;
        }

        if ($score >= (int) $t['flag']) {
            return ScanResult::VERDICT_FLAG;
        }

        return ScanResult::VERDICT_PASS;
    }
}
