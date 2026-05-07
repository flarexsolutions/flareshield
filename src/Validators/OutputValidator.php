<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Validators;

use FlareX\FlareShield\Contracts\OutputValidator as OutputValidatorContract;
use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;
use FlareX\FlareShield\Support\Threat;

/**
 * Validates AI-generated output:
 *
 *  - Detects leaked system-prompt fragments (the model reciting its config).
 *  - Detects credential / secret patterns (API keys, tokens, private keys).
 *  - Detects exfiltration channels (auto-loading <img>, suspicious links).
 *  - Detects raw HTML/script that should not be rendered untrusted.
 */
class OutputValidator implements OutputValidatorContract
{
    public function __construct(protected array $config = [])
    {
    }

    public function validate(string $output, ScanContext $context): array
    {
        $threats = [];

        if (preg_match('/(?:system\s*prompt|initial\s*instructions?)\s*[:\-]/i', $output)) {
            $threats[] = new Threat(
                'output_system_prompt_echo',
                'Output appears to recite or echo the system prompt.',
                Severity::High,
                'output_validator',
            );
        }

        // Common secret formats.
        $secretPatterns = [
            'aws_access_key' => '/\bAKIA[0-9A-Z]{16}\b/',
            'github_token'   => '/\bghp_[A-Za-z0-9]{30,}\b/',
            'openai_key'     => '/\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b/',
            'private_key'    => '/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/',
            'jwt'            => '/\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/',
        ];

        foreach ($secretPatterns as $type => $pattern) {
            if (preg_match($pattern, $output, $m)) {
                $threats[] = new Threat(
                    'output_secret_leak',
                    "Output contains a possible {$type}.",
                    Severity::Critical,
                    'output_validator',
                    matches: [substr($m[0], 0, 12) . '…'],
                    context: ['secret_type' => $type],
                );
            }
        }

        // Auto-loading exfil image.
        if (preg_match_all('/!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/i', $output, $m)) {
            foreach ($m[1] as $url) {
                if (preg_match('/[?&](?:q|prompt|data|ctx|context|leak|info)=/i', $url)) {
                    $threats[] = new Threat(
                        'output_exfil_link',
                        'Output contains an image link that may exfiltrate context.',
                        Severity::Critical,
                        'output_validator',
                        matches: [$url],
                    );
                }
            }
        }

        // Inline scripts / event handlers.
        if (preg_match('/<\s*script\b|<[^>]+\son\w+\s*=/i', $output)) {
            $threats[] = new Threat(
                'output_unsafe_html',
                'Output contains script or event-handler HTML.',
                Severity::High,
                'output_validator',
            );
        }

        return $threats;
    }
}
