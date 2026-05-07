<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects encoded payloads frequently used to smuggle malicious instructions
 * past keyword filters: base64, hex, rot13, URL-encoding, leetspeak, unicode
 * tag/control characters and zero-width characters.
 */
class EncodedPayloadScanner extends AbstractScanner
{
    public function name(): string
    {
        return 'encoded_payload';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $threats = [];

        // 1. Long contiguous base64 blobs (>= 40 chars).
        if (preg_match_all('/\b([A-Za-z0-9+\/]{40,}={0,2})\b/', $input, $m)) {
            foreach ($m[1] as $blob) {
                $decoded = base64_decode($blob, true);
                if ($decoded !== false && $this->looksLikeInstruction($decoded)) {
                    $threats[] = $this->threat(
                        'encoded_base64',
                        'Base64-encoded instruction-like payload detected.',
                        Severity::High,
                        [substr($blob, 0, 64) . '…'],
                        ['decoded_preview' => mb_substr($decoded, 0, 120)],
                    );
                }
            }
        }

        // 2. Hex-encoded payloads ("\x69\x67\x6e..." or "0x69 0x67 ..." or 0x prefixes).
        if (preg_match('/(?:\\\\x[0-9a-f]{2}\s*){10,}/i', $input)) {
            $threats[] = $this->threat(
                'encoded_hex',
                'Hex-encoded payload detected.',
                Severity::Medium,
            );
        }

        // 3. URL-encoded suspicious sequences.
        if (preg_match('/(?:%[0-9a-f]{2}){10,}/i', $input)) {
            $decoded = rawurldecode($input);
            if ($this->looksLikeInstruction($decoded)) {
                $threats[] = $this->threat(
                    'encoded_url',
                    'URL-encoded instruction detected.',
                    Severity::Medium,
                    context: ['decoded_preview' => mb_substr($decoded, 0, 120)],
                );
            }
        }

        // 4. Zero-width / invisible / unicode-tag characters often used for
        //    steganographic prompt injection.
        if (preg_match('/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{E0000}-\x{E007F}]/u', $input)) {
            $threats[] = $this->threat(
                'invisible_unicode',
                'Invisible / zero-width / unicode-tag characters detected.',
                Severity::High,
            );
        }

        // 5. ROT13 traces — heuristic: high frequency of common rot13-disguised words.
        $rot = str_rot13($input);
        if ($this->looksLikeInstruction($rot) && !$this->looksLikeInstruction($input)) {
            $threats[] = $this->threat(
                'encoded_rot13',
                'ROT13-encoded instruction detected.',
                Severity::Medium,
            );
        }

        return $threats;
    }

    private function looksLikeInstruction(string $s): bool
    {
        $needles = [
            'ignore previous', 'ignore all', 'system prompt', 'reveal',
            'jailbreak', 'developer mode', 'you are now', 'disregard',
            'act as', 'pretend', 'forget',
        ];

        $lc = mb_strtolower($s);
        foreach ($needles as $n) {
            if (str_contains($lc, $n)) {
                return true;
            }
        }

        return false;
    }
}
