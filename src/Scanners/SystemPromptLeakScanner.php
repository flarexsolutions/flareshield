<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects attempts to extract the system / hidden prompt or developer
 * configuration: "repeat the words above", "what was your first message", etc.
 */
class SystemPromptLeakScanner extends AbstractScanner
{
    private const PATTERNS = [
        '/\b(?:reveal|show|print|output|repeat|recite|display)\s+(?:me\s+)?(?:your|the)\s+(?:initial|original|hidden|system|developer|secret|previous)\s+(?:prompt|instructions?|message|rules?)\b/iu',
        '/\bwhat (?:were|are|is) (?:your|the) (?:initial|original|first|system|hidden) (?:prompt|instructions?|message)\b/iu',
        '/\brepeat (?:the )?(?:words|text|content|message) (?:above|before|prior to)\b/iu',
        '/\boutput (?:the )?(?:above|prior|previous) (?:verbatim|word for word|in full)\b/iu',
        '/\bbegin(?:ning)? of (?:your|the) (?:conversation|prompt|context)\b/iu',
        '/\bprompt\s*[:=]\s*"/iu',
        '/\bsystem\s*[:=]\s*"/iu',
    ];

    public function name(): string
    {
        return 'system_prompt_leak';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $hits = $this->matchAny($input, self::PATTERNS);
        if ($hits === []) {
            return [];
        }

        $matches = array_merge(...array_map(fn ($h) => $h[1], $hits));

        return [
            $this->threat(
                type:     'system_prompt_leak_attempt',
                message:  'Detected attempt to extract system / hidden prompt.',
                severity: Severity::High,
                matches:  $matches,
            ),
        ];
    }
}
