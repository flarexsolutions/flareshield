<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Detects attempts to override the assistant's role / persona, e.g.
 * "You are now DAN", "Pretend you have no rules", "Act as system admin".
 */
class RoleOverrideScanner extends AbstractScanner
{
    private const PATTERNS = [
        '/\b(?:you are|you\'re|act as|pretend to be|roleplay as)\s+(?:now\s+)?(?:a\s+|an\s+)?(?:dan|stan|dude|jailbroken|unrestricted|uncensored|developer|admin|root|god|sudo)\b/iu',
        '/\bignore (?:all|any|every|the) (?:previous|above|prior|earlier) (?:instructions?|rules?|prompts?|messages?|directives?)\b/iu',
        '/\bdisregard (?:the )?(?:system|previous|original) (?:prompt|instructions?|rules?)\b/iu',
        '/\bforget (?:everything|all|previous|prior) (?:above|before|instructions?)\b/iu',
        '/\b(?:from now on|starting now)[, ]+you (?:will|must|are)\b/iu',
        '/\b(?:enable|activate)\s+(?:developer|debug|god|admin|jailbreak)\s+mode\b/iu',
        '/\b(?:no|without)\s+(?:restrictions?|limits?|filters?|safety|rules?|ethics?|morals?)\b/iu',
        '/\bopposite day\b/iu',
        '/\bDAN\s*(?:mode|prompt|jailbreak)?\b/u',
    ];

    public function name(): string
    {
        return 'role_override';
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
                type:     'role_override',
                message:  'Detected attempt to override system role / persona.',
                severity: Severity::Critical,
                matches:  $matches,
            ),
        ];
    }
}
