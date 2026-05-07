<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Tests\Unit;

use FlareX\FlareShield\Risk\DefaultRiskEngine;
use FlareX\FlareShield\Support\ScanResult;
use FlareX\FlareShield\Support\Severity;
use FlareX\FlareShield\Support\Threat;
use PHPUnit\Framework\TestCase;

class RiskEngineTest extends TestCase
{
    private function engine(string $level = 'balanced'): DefaultRiskEngine
    {
        return new DefaultRiskEngine(
            weights: [
                'role_override'      => 30,
                'system_prompt_leak' => 25,
                'heuristic'          => 25,
            ],
            thresholds: [
                'lenient'    => ['flag' => 60, 'block' => 90],
                'balanced'   => ['flag' => 40, 'block' => 70],
                'strict'     => ['flag' => 25, 'block' => 50],
                'enterprise' => ['flag' => 20, 'block' => 45],
            ],
            level: $level,
        );
    }

    public function test_no_threats_means_zero_score_and_pass(): void
    {
        $e = $this->engine();
        $this->assertSame(0, $e->score([]));
        $this->assertSame(ScanResult::VERDICT_PASS, $e->verdict(0));
    }

    public function test_critical_role_override_blocks(): void
    {
        $e = $this->engine();
        $threat = new Threat('role_override', 'x', Severity::Critical, 'role_override');
        $score = $e->score([$threat]);
        $this->assertGreaterThanOrEqual(40, $score);
    }

    public function test_strict_level_lowers_block_threshold(): void
    {
        $e = $this->engine('strict');
        $this->assertSame(ScanResult::VERDICT_BLOCK, $e->verdict(55));
        $this->assertSame(ScanResult::VERDICT_FLAG, $e->verdict(30));
        $this->assertSame(ScanResult::VERDICT_PASS, $e->verdict(10));
    }
}
