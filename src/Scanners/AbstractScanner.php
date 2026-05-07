<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Contracts\Scanner;
use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;
use FlareX\FlareShield\Support\Threat;

abstract class AbstractScanner implements Scanner
{
    public function __construct(protected array $config = [])
    {
    }

    /**
     * Helper to instantiate a Threat using this scanner's name.
     */
    protected function threat(
        string $type,
        string $message,
        Severity $severity,
        array $matches = [],
        array $context = [],
    ): Threat {
        return new Threat($type, $message, $severity, $this->name(), $matches, $context);
    }

    /**
     * Normalize the input for matching: lower-case, decoded, whitespace-collapsed.
     * The normalized form is used for detection only; the original input is
     * always preserved for logging and downstream processing.
     */
    protected function normalize(string $input): string
    {
        $decoded = html_entity_decode($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $decoded = preg_replace('/\s+/u', ' ', $decoded) ?? $decoded;

        return mb_strtolower(trim($decoded));
    }

    /**
     * @param string[] $patterns
     * @return array{0:string,1:array<int,string>}[]  list of [pattern, matches]
     */
    protected function matchAny(string $input, array $patterns): array
    {
        $hits = [];
        foreach ($patterns as $pattern) {
            $isRegex = str_starts_with($pattern, '/') && preg_match('/[a-zA-Z]*$/', substr($pattern, strrpos($pattern, '/') + 1));
            if ($isRegex && @preg_match($pattern, '') !== false) {
                if (preg_match_all($pattern, $input, $m)) {
                    $hits[] = [$pattern, $m[0]];
                }
            } elseif (str_contains(mb_strtolower($input), mb_strtolower($pattern))) {
                $hits[] = [$pattern, [$pattern]];
            }
        }

        return $hits;
    }

    public function scan(string $input, ScanContext $context): array
    {
        return [];
    }
}
