<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Support;

/**
 * Aggregated outcome of a scan operation.
 *
 * A ScanResult is the canonical return type for every guard. It holds the
 * computed risk score, the list of threats, the textual content (possibly
 * sanitized), the verdict (pass / flag / block) and the originating context.
 */
final class ScanResult implements \JsonSerializable
{
    public const VERDICT_PASS  = 'pass';
    public const VERDICT_FLAG  = 'flag';
    public const VERDICT_BLOCK = 'block';

    /** @param Threat[] $threats */
    public function __construct(
        public readonly string $content,
        public readonly array $threats,
        public readonly int $score,
        public readonly string $verdict,
        public readonly ScanContext $context,
        public readonly ?string $sanitized = null,
    ) {}

    public function blocked(): bool
    {
        return $this->verdict === self::VERDICT_BLOCK;
    }

    public function flagged(): bool
    {
        return $this->verdict === self::VERDICT_FLAG;
    }

    public function passed(): bool
    {
        return $this->verdict === self::VERDICT_PASS;
    }

    public function highestSeverity(): ?Severity
    {
        if ($this->threats === []) {
            return null;
        }

        return collect($this->threats)
            ->sortByDesc(fn (Threat $t) => $t->severity->value)
            ->first()
            ->severity;
    }

    public function safeContent(): string
    {
        return $this->sanitized ?? $this->content;
    }

    public function toArray(): array
    {
        return [
            'verdict'   => $this->verdict,
            'score'     => $this->score,
            'threats'   => array_map(fn (Threat $t) => $t->toArray(), $this->threats),
            'context'   => $this->context->toArray(),
            'sanitized' => $this->sanitized !== null,
        ];
    }

    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
