<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Support;

/**
 * Immutable description of a single detected threat.
 */
final class Threat implements \JsonSerializable
{
    public function __construct(
        public readonly string $type,
        public readonly string $message,
        public readonly Severity $severity,
        public readonly string $scanner,
        public readonly array $matches = [],
        public readonly array $context = [],
    ) {}

    public function toArray(): array
    {
        return [
            'type'     => $this->type,
            'message'  => $this->message,
            'severity' => $this->severity->label(),
            'score'    => $this->severity->value,
            'scanner'  => $this->scanner,
            'matches'  => $this->matches,
            'context'  => $this->context,
        ];
    }

    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
