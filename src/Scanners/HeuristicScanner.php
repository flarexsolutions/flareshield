<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Pattern / keyword based detection. Reads `flareshield.denylist` and
 * `flareshield.allowlist` and supports both literal substrings and PCRE
 * regular expressions (a string starting with "/" is treated as regex).
 */
class HeuristicScanner extends AbstractScanner
{
    public function name(): string
    {
        return 'heuristic';
    }

    public function scan(string $input, ScanContext $context): array
    {
        $denylist  = (array) ($this->config['denylist'] ?? []);
        $allowlist = (array) ($this->config['allowlist'] ?? []);

        // If the prompt unambiguously matches an allowlisted phrase, skip.
        if ($this->matchAny($input, $allowlist) !== []) {
            return [];
        }

        $hits = $this->matchAny($input, $denylist);
        if ($hits === []) {
            return [];
        }

        $matched = array_merge(...array_map(fn ($h) => $h[1], $hits));

        return [
            $this->threat(
                type:     'denylist_match',
                message:  'Input matched a configured denylist pattern.',
                severity: Severity::High,
                matches:  $matched,
            ),
        ];
    }
}
