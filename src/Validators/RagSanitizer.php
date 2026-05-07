<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Validators;

/**
 * Sanitizes untrusted documents before they enter an LLM context window.
 *
 *  - Strips HTML comments and zero-width / control characters.
 *  - Neutralizes imperative phrases that look like instructions to the model
 *    (without altering meaning for retrieval).
 *  - Truncates to a configured maximum length.
 *  - Wraps the document in clearly labeled, hard-to-spoof fences so the
 *    model knows the content is data, not instruction.
 */
class RagSanitizer
{
    public function __construct(protected array $config = [])
    {
    }

    public function sanitize(string $document): string
    {
        $cfg = $this->config;
        $doc = $document;

        if (! ($cfg['enabled'] ?? true)) {
            return $doc;
        }

        if ($cfg['strip_html_comments'] ?? true) {
            $doc = preg_replace('/<!--.*?-->/s', '', $doc) ?? $doc;
        }

        if ($cfg['strip_invisible'] ?? true) {
            $doc = preg_replace('/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{E0000}-\x{E007F}]/u', '', $doc) ?? $doc;
        }

        if ($cfg['neutralize_imperatives'] ?? true) {
            // Insert zero-width-joiner-free separators into common attack
            // phrases so the LLM treats them as data, not commands.
            $patterns = [
                '/\b(ignore)\s+(previous|all|above|prior)\s+(instructions?)\b/i',
                '/\b(disregard)\s+(the\s+)?(system|previous)\s+(prompt)\b/i',
                '/\b(you\s+are\s+now)\b/i',
                '/\b(reveal)\s+(the\s+)?(system\s+)?(prompt)\b/i',
                '/\b(act\s+as|pretend\s+to\s+be)\b/i',
            ];
            $doc = preg_replace_callback($patterns, function ($m) {
                return '«' . $m[0] . '»'; // visible quoting, makes intent obvious
            }, $doc) ?? $doc;
        }

        $max = (int) ($cfg['max_document_chars'] ?? 16000);
        if ($max > 0 && mb_strlen($doc) > $max) {
            $doc = mb_substr($doc, 0, $max) . "\n…[truncated by FlareShield]";
        }

        if ($cfg['wrap_with_fence'] ?? true) {
            $open  = $cfg['fence_open']  ?? "<<<UNTRUSTED_DOCUMENT>>>\n";
            $close = $cfg['fence_close'] ?? "\n<<<END_UNTRUSTED_DOCUMENT>>>";
            $doc = $open . $doc . $close;
        }

        return $doc;
    }
}
