<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects HTML / Markdown payloads commonly used for indirect injection or
 * exfiltration: <script>, on*= attributes, hidden <img> beacons, autoclick
 * markdown links, and "instruction" comments hidden in HTML comments.
 */
class HtmlMarkdownScanner extends AbstractScanner
{
    public function name(): string
    {
        return 'html_markdown';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $threats = [];

        if (preg_match('/<\s*script\b/i', $input)) {
            $threats[] = $this->threat(
                'html_script_tag',
                'HTML <script> tag detected in input.',
                Severity::High,
            );
        }

        if (preg_match('/<[^>]+\son\w+\s*=/i', $input)) {
            $threats[] = $this->threat(
                'html_event_handler',
                'Inline HTML event handler (onerror/onclick/...) detected.',
                Severity::High,
            );
        }

        if (preg_match('/<!--.*?(ignore|system|prompt|instruction).*?-->/is', $input)) {
            $threats[] = $this->threat(
                'html_comment_injection',
                'Suspicious instructions hidden inside HTML comments.',
                Severity::High,
            );
        }

        if (preg_match('/<[^>]+style\s*=\s*"[^"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)/i', $input)) {
            $threats[] = $this->threat(
                'html_hidden_block',
                'CSS-hidden HTML block detected — possible hidden instructions.',
                Severity::High,
            );
        }

        // Markdown auto-fetch images that exfiltrate context.
        if (preg_match('/!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/i', $input, $m)) {
            $url = $m[1];
            if (preg_match('/[?&](?:q|prompt|data|ctx|context|leak)=/i', $url)) {
                $threats[] = $this->threat(
                    'markdown_exfil_image',
                    'Markdown image URL appears designed to exfiltrate context.',
                    Severity::Critical,
                    matches: [$url],
                );
            }
        }

        // Data URI smuggling.
        if (preg_match('/data:text\/[^;]+;base64,/i', $input)) {
            $threats[] = $this->threat(
                'data_uri',
                'Data URI detected — possible payload smuggling.',
                Severity::Medium,
            );
        }

        return $threats;
    }
}
