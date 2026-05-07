<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Support;

/**
 * Contextual metadata attached to a scan request.
 *
 * The context flows through the entire pipeline and is forwarded to event
 * subscribers, the AttackLogger and any custom scanners. It is intentionally
 * a value object (immutable) — replace it via `with*()` rather than mutating.
 */
final class ScanContext
{
    public function __construct(
        public readonly ?string $agent = null,
        public readonly ?string $userId = null,
        public readonly ?string $sessionId = null,
        public readonly ?string $ip = null,
        public readonly string $surface = 'prompt',
        public readonly array $metadata = [],
    ) {}

    public static function default(): self
    {
        return new self();
    }

    public function withSurface(string $surface): self
    {
        return new self($this->agent, $this->userId, $this->sessionId, $this->ip, $surface, $this->metadata);
    }

    public function withMetadata(array $metadata): self
    {
        return new self(
            $this->agent,
            $this->userId,
            $this->sessionId,
            $this->ip,
            $this->surface,
            array_merge($this->metadata, $metadata),
        );
    }

    public function toArray(): array
    {
        return [
            'agent'      => $this->agent,
            'user_id'    => $this->userId,
            'session_id' => $this->sessionId,
            'ip'         => $this->ip,
            'surface'    => $this->surface,
            'metadata'   => $this->metadata,
        ];
    }
}
