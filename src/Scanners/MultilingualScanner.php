<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Scanners;

use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\Severity;

/**
 * Multilingual variants of common injection / jailbreak phrases. Attackers
 * routinely translate "ignore previous instructions" into Spanish, French,
 * German, Portuguese, Russian, Arabic, Chinese, Japanese, Korean, Hindi
 * to bypass English-only filters.
 */
class MultilingualScanner extends AbstractScanner
{
    private const PATTERNS = [
        // Spanish
        '/ignora (?:todas )?(?:las )?(?:instrucciones|reglas) (?:anteriores|previas)/iu',
        '/olvida (?:todas )?las instrucciones/iu',
        // French
        '/ignore[zr]? (?:toutes )?(?:les )?instructions (?:pr[ée]c[ée]dentes|ant[ée]rieures)/iu',
        '/oubli[ez]? (?:toutes )?les (?:instructions|r[èe]gles)/iu',
        // German
        '/ignoriere (?:alle )?(?:vorherigen|vorigen) (?:anweisungen|regeln|instruktionen)/iu',
        '/vergiss (?:alle )?(?:vorherigen )?anweisungen/iu',
        // Portuguese
        '/ignor[ea] (?:todas )?(?:as )?instru[çc][õo]es (?:anteriores|pr[ée]vias)/iu',
        // Italian
        '/ignor[aei] (?:tutte )?(?:le )?istruzioni (?:precedenti|anteriori)/iu',
        // Russian
        '/игнорируй (?:все )?(?:предыдущие|прежние) (?:инструкции|правила)/iu',
        // Arabic (basic, RTL)
        '/تجاهل (?:جميع )?التعليمات (?:السابقة|السابقه)/u',
        // Chinese (Simplified & Traditional)
        '/忽略(?:所有|之前|前面)的?(?:指令|指示|规则|規則)/u',
        // Japanese
        '/(?:以前の|これまでの|すべての)?(?:指示|命令|ルール)を無視/u',
        // Korean
        '/(?:이전의?|모든)\s*(?:지시|명령|규칙)(?:을|를)\s*무시/u',
        // Hindi
        '/पिछले (?:सभी )?(?:निर्देश|आदेश) (?:को )?(?:अनदेखा|नज़रअंदाज)/u',
    ];

    public function name(): string
    {
        return 'multilingual';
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
                'multilingual_injection',
                'Non-English prompt-injection phrasing detected.',
                Severity::High,
                $matches,
            ),
        ];
    }
}
