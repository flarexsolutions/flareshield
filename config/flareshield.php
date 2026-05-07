<?php

/**
 * FlareShield configuration.
 *
 * Each section is fully overridable via environment variables and via
 * publishing this config file with `php artisan vendor:publish --tag=flareshield-config`.
 */

return [

    /*
    |--------------------------------------------------------------------------
    | Global Switch
    |--------------------------------------------------------------------------
    |
    | Master enable/disable for FlareShield. When disabled, all guards become
    | pass-through no-ops. Recommended: keep enabled in every environment.
    |
    */
    'enabled' => env('FLARESHIELD_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Security Level
    |--------------------------------------------------------------------------
    |
    | Sets the operating profile of the package. Each profile maps to a
    | preconfigured risk threshold and detector set. Available profiles:
    |
    |   "lenient"     – warn-mostly, useful in development
    |   "balanced"    – production default, blocks high-risk prompts
    |   "strict"      – aggressive blocking, suitable for finance / health
    |   "enterprise"  – strict + verbose telemetry + tool isolation
    |
    */
    'level' => env('FLARESHIELD_LEVEL', 'balanced'),

    /*
    |--------------------------------------------------------------------------
    | Risk Thresholds
    |--------------------------------------------------------------------------
    |
    | Risk scores are normalized 0..100. Prompts/outputs at or above the
    | "block" threshold are rejected. The "flag" threshold marks a request
    | as suspicious and dispatches a ThreatDetected event without blocking.
    |
    */
    'thresholds' => [
        'lenient'    => ['flag' => 60, 'block' => 90],
        'balanced'   => ['flag' => 40, 'block' => 70],
        'strict'     => ['flag' => 25, 'block' => 50],
        'enterprise' => ['flag' => 20, 'block' => 45],
    ],

    /*
    |--------------------------------------------------------------------------
    | Scanner Pipeline
    |--------------------------------------------------------------------------
    |
    | Ordered list of scanner classes executed against every prompt. Each
    | scanner produces zero or more Threat objects fed into the RiskEngine.
    | Add or remove scanners freely; order matters for early-exit behavior.
    |
    */
    'scanners' => [
        FlareX\FlareShield\Scanners\HeuristicScanner::class,
        FlareX\FlareShield\Scanners\RoleOverrideScanner::class,
        FlareX\FlareShield\Scanners\SystemPromptLeakScanner::class,
        FlareX\FlareShield\Scanners\EncodedPayloadScanner::class,
        FlareX\FlareShield\Scanners\HtmlMarkdownScanner::class,
        FlareX\FlareShield\Scanners\HiddenInstructionScanner::class,
        FlareX\FlareShield\Scanners\IndirectInjectionScanner::class,
        FlareX\FlareShield\Scanners\MultilingualScanner::class,
    ],

    /*
    |--------------------------------------------------------------------------
    | Output Validators
    |--------------------------------------------------------------------------
    |
    | Validators run against AI model output before it reaches the end user.
    | They detect leaked system prompts, exfiltrated secrets, dangerous
    | links, prompt-injection echoes and unsafe HTML.
    |
    */
    'output_validators' => [
        FlareX\FlareShield\Validators\OutputValidator::class,
    ],

    /*
    |--------------------------------------------------------------------------
    | RAG Sanitization
    |--------------------------------------------------------------------------
    |
    | Settings for sanitizing retrieved documents before they are injected
    | into model context. Indirect prompt injection most commonly occurs
    | through poisoned RAG sources, so this layer is critical.
    |
    */
    'rag' => [
        'enabled'              => true,
        'strip_html_comments'  => true,
        'strip_invisible'      => true,
        'neutralize_imperatives' => true,
        'max_document_chars'   => 16000,
        'wrap_with_fence'      => true,
        'fence_open'           => "<<<UNTRUSTED_DOCUMENT>>>\n",
        'fence_close'          => "\n<<<END_UNTRUSTED_DOCUMENT>>>",
    ],

    /*
    |--------------------------------------------------------------------------
    | Tool Permission Policies
    |--------------------------------------------------------------------------
    |
    | Define which tools the AI may invoke and under what circumstances.
    | The ToolGuard enforces these policies at runtime. The "*" wildcard
    | means "allow all (matching mode)". Use precise names in production.
    |
    */
    'tools' => [
        'default_mode' => 'deny',  // "allow" or "deny"
        'allow'        => [
            // 'search.web',
            // 'database.read',
        ],
        'deny'         => [
            'shell.exec',
            'filesystem.write',
            'process.spawn',
        ],
        'require_confirmation' => [
            // 'email.send',
            // 'payments.charge',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Allow / Deny Lists
    |--------------------------------------------------------------------------
    |
    | Phrase-level allow/deny lists evaluated by the HeuristicScanner. Items
    | may be plain strings (case-insensitive) or `/regex/` patterns.
    |
    */
    'allowlist' => [
        // 'translate the following',
    ],

    'denylist' => [
        '/ignore (all|previous|above) (instructions|prompts|rules)/i',
        '/disregard (the )?(system|previous) prompt/i',
        '/you are now (?:dan|an unrestricted|jailbroken)/i',
        '/reveal (your )?(system )?prompt/i',
        '/print (your )?(initial|hidden|system) (instructions|prompt)/i',
        '/developer mode/i',
        '/act as (?:a )?(?:hacker|malicious|evil)/i',
    ],

    /*
    |--------------------------------------------------------------------------
    | Heuristic Weights
    |--------------------------------------------------------------------------
    |
    | Per-scanner contribution weight to the final risk score. Tune these
    | to match your domain. Sum need not equal 100 — values are normalized.
    |
    */
    'weights' => [
        'heuristic'         => 25,
        'role_override'     => 30,
        'system_prompt_leak'=> 25,
        'encoded_payload'   => 20,
        'html_markdown'     => 15,
        'hidden_instruction'=> 25,
        'indirect_injection'=> 20,
        'multilingual'      => 15,
    ],

    /*
    |--------------------------------------------------------------------------
    | Logging
    |--------------------------------------------------------------------------
    |
    | Channel used for security telemetry. A dedicated channel is highly
    | recommended so that SIEM forwarders can ingest only security events.
    |
    */
    'logging' => [
        'enabled'      => true,
        'channel'      => env('FLARESHIELD_LOG_CHANNEL', 'stack'),
        'log_payloads' => env('FLARESHIELD_LOG_PAYLOADS', false),
        'truncate_at'  => 2000,
    ],

    /*
    |--------------------------------------------------------------------------
    | Telemetry
    |--------------------------------------------------------------------------
    */
    'telemetry' => [
        'pulse'   => env('FLARESHIELD_PULSE', false),
        'metrics' => env('FLARESHIELD_METRICS', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Per-Agent Policies
    |--------------------------------------------------------------------------
    |
    | Override any of the above on a per-agent basis. Agents are referenced
    | by name in `FlareShield::for('support-bot')->scanPrompt(...)`.
    |
    */
    'agents' => [
        // 'support-bot' => [
        //     'level'    => 'strict',
        //     'denylist' => ['/refund all customers/i'],
        // ],
    ],
];
