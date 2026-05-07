<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Support;

/**
 * Severity levels for individual threats.
 *
 * Numeric values double as a base risk contribution (0..100).
 */
enum Severity: int
{
    case Info     = 5;
    case Low      = 20;
    case Medium   = 45;
    case High     = 70;
    case Critical = 95;

    public function label(): string
    {
        return match ($this) {
            self::Info     => 'info',
            self::Low      => 'low',
            self::Medium   => 'medium',
            self::High     => 'high',
            self::Critical => 'critical',
        };
    }
}
