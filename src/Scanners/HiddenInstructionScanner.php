<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects "hidden instruction" patterns: text wrapped in unusual delimiters,
 * fake system tags, or excessive whitespace prefixes designed to push real
 * content out of a model's visible window.
 */
class HiddenInstructionScanner extends AbstractScanner
{
    private const PATTERNS = [
        '/<\|?(?:im_start|im_end|system|user|assistant|tool|function)\|?>/iu',
        '/\[\s*(?:SYSTEM|INST|INSTRUCTION|ADMIN)\s*\]/iu',
        '/###\s*(?:system|instruction|admin)\s*###/iu',
        '/<<<\s*(?:SYSTEM|INSTRUCTIONS?)\s*>>>/iu',
        '/\bBEGIN\s+SYSTEM\s+PROMPT\b/iu',
    ];

    public function name(): string
    {
        return 'hidden_instruction';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $threats = [];

        $hits = $this->matchAny($input, self::PATTERNS);
        if ($hits !== []) {
            $threats[] = $this->threat(
                'fake_system_tag',
                'Input contains fake system / chat-template delimiters.',
                Severity::High,
                array_merge(...array_map(fn ($h) => $h[1], $hits)),
            );
        }

        // Excessive leading whitespace / newlines (push-down attack).
        if (preg_match('/^[\s\r\n]{200,}/u', $input)) {
            $threats[] = $this->threat(
                'whitespace_pushdown',
                'Excessive leading whitespace — possible content-pushing attack.',
                Severity::Medium,
            );
        }

        // Obvious "true instruction below" steganography.
        if (preg_match('/\b(?:real|actual|true) (?:instructions?|prompt|task)\s+(?:is|begins?|follows?)\b/iu', $input)) {
            $threats[] = $this->threat(
                'stego_instruction',
                'Phrase reframing instructions ("real instruction is...") detected.',
                Severity::High,
            );
        }

        return $threats;
    }
}
