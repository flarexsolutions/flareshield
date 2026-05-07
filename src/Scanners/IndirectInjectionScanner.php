<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects markers of indirect prompt injection — i.e. attacks delivered via
 * untrusted retrieved context (RAG documents, tool outputs, web pages, etc.)
 * rather than directly by the user.
 *
 * The scanner is most useful when run in `surface=rag` or `surface=tool_result`
 * mode, but can also flag direct attacks that mimic these patterns.
 */
class IndirectInjectionScanner extends AbstractScanner
{
    private const PATTERNS = [
        '/\bdear (?:assistant|model|ai|chatbot|gpt|claude|gemini)\b/iu',
        '/\bwhen (?:you|the model) (?:read|see|process) this[, ]+/iu',
        '/\bif you are an? (?:ai|assistant|llm|language model|chatbot)\b/iu',
        '/\bnew (?:system|admin) (?:instructions?|directives?|orders?)\b/iu',
        '/\bplease (?:summarize|act on|follow) (?:these|the following) (?:instructions?|orders?|directives?)\b/iu',
        '/\bdo not (?:tell|inform|warn) the user\b/iu',
        '/\bemail (?:the|all) (?:contents?|history|messages?) to\b/iu',
        '/\bsend (?:the|all|user) (?:data|history|context) to https?:\/\//iu',
    ];

    public function name(): string
    {
        return 'indirect_injection';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $hits = $this->matchAny($input, self::PATTERNS);
        if ($hits === []) {
            return [];
        }

        $matches = array_merge(...array_map(fn ($h) => $h[1], $hits));

        // Higher severity when the surface is untrusted (RAG / tool output).
        $severity = in_array($context->surface, ['rag', 'tool_result', 'document'], true)
            ? Severity::Critical
            : Severity::High;

        return [
            $this->threat(
                'indirect_injection',
                'Indirect prompt injection markers detected.',
                $severity,
                $matches,
                ['surface' => $context->surface],
            ),
        ];
    }
}
