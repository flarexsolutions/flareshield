<?php

declare(strict_types=1);

namespace FlareX\FlareShield;

use FlareX\FlareShield\Contracts\AttackLogger;
use FlareX\FlareShield\Contracts\OutputValidator;
use FlareX\FlareShield\Contracts\RiskEngine;
use FlareX\FlareShield\Contracts\Scanner;
use FlareX\FlareShield\Contracts\ToolPolicy;
use FlareX\FlareShield\Events\OutputScanned;
use FlareX\FlareShield\Events\PromptScanned;
use FlareX\FlareShield\Events\ThreatDetected;
use FlareX\FlareShield\Events\ToolCallBlocked;
use FlareX\FlareShield\Exceptions\PromptInjectionException;
use FlareX\FlareShield\Exceptions\RagInjectionException;
use FlareX\FlareShield\Exceptions\ToolPermissionException;
use FlareX\FlareShield\Exceptions\UnsafeOutputException;
use FlareX\FlareShield\Risk\DefaultRiskEngine;
use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\ScanResult;
use FlareX\FlareShield\Support\Threat;
use FlareX\FlareShield\Validators\RagSanitizer;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;

/**
 * Central facade-backed manager. All public APIs route through here so
 * `for()` / per-agent overrides, event dispatch and logging stay consistent.
 */
class FlareShield
{
    /** Per-agent override (config key into `flareshield.agents.<name>`). */
    protected ?string $agent = null;

    public function __construct(
        protected Container $container,
        protected Dispatcher $events,
        protected AttackLogger $logger,
        protected array $baseConfig,
    ) {
    }

    /**
     * Scope subsequent calls to a named agent's configuration.
     */
    public function for(string $agent): self
    {
        $clone = clone $this;
        $clone->agent = $agent;

        return $clone;
    }

    /**
     * Run the configured scanner pipeline against a user prompt.
     */
    public function scanPrompt(string $prompt, ?ScanContext $context = null): ScanResult
    {
        $context ??= ScanContext::default();
        $context = $context->withSurface($context->surface ?: 'prompt');

        $config = $this->resolvedConfig();
        if (! ($config['enabled'] ?? true)) {
            return new ScanResult($prompt, [], 0, ScanResult::VERDICT_PASS, $context);
        }

        $threats = $this->runScanners($prompt, $context, $config);
        $engine  = $this->riskEngine($config);
        $score   = $engine->score($threats);
        $verdict = $engine->verdict($score);

        $result = new ScanResult($prompt, $threats, $score, $verdict, $context);

        $this->events->dispatch(new PromptScanned($result));
        if (! $result->passed()) {
            $this->events->dispatch(new ThreatDetected($result));
        }
        $this->logger->record($result);

        return $result;
    }

    /**
     * Convenience: throw on block, return content otherwise.
     */
    public function guardPrompt(string $prompt, ?ScanContext $context = null): string
    {
        $result = $this->scanPrompt($prompt, $context);

        if ($result->blocked()) {
            throw new PromptInjectionException(
                'FlareShield blocked a prompt (score=' . $result->score . ').',
                $result,
            );
        }

        return $result->content;
    }

    /**
     * Scan AI-generated output before it reaches the end user.
     */
    public function scanOutput(string $output, ?ScanContext $context = null): ScanResult
    {
        $context ??= ScanContext::default();
        $context = $context->withSurface('output');

        $config = $this->resolvedConfig();
        if (! ($config['enabled'] ?? true)) {
            return new ScanResult($output, [], 0, ScanResult::VERDICT_PASS, $context);
        }

        $threats = [];
        foreach ((array) ($config['output_validators'] ?? []) as $class) {
            /** @var OutputValidator $validator */
            $validator = $this->container->make($class);
            $threats = array_merge($threats, $validator->validate($output, $context));
        }

        $engine  = $this->riskEngine($config);
        $score   = $engine->score($threats);
        $verdict = $engine->verdict($score);

        $result = new ScanResult($output, $threats, $score, $verdict, $context);
        $this->events->dispatch(new OutputScanned($result));
        if (! $result->passed()) {
            $this->events->dispatch(new ThreatDetected($result));
        }
        $this->logger->record($result);

        return $result;
    }

    public function guardOutput(string $output, ?ScanContext $context = null): string
    {
        $result = $this->scanOutput($output, $context);

        if ($result->blocked()) {
            throw new UnsafeOutputException(
                'FlareShield blocked unsafe AI output (score=' . $result->score . ').',
                $result,
            );
        }

        return $result->content;
    }

    /**
     * Sanitize a RAG document and scan it for indirect injection.
     */
    public function sanitizeDocument(string $document, ?ScanContext $context = null): ScanResult
    {
        $context ??= ScanContext::default();
        $context = $context->withSurface('rag');
        $config  = $this->resolvedConfig();

        $threats = $this->runScanners($document, $context, $config);
        $engine  = $this->riskEngine($config);
        $score   = $engine->score($threats);
        $verdict = $engine->verdict($score);

        /** @var RagSanitizer $sanitizer */
        $sanitizer = $this->container->make(RagSanitizer::class);
        $sanitized = $sanitizer->sanitize($document);

        $result = new ScanResult($document, $threats, $score, $verdict, $context, $sanitized);

        if (! $result->passed()) {
            $this->events->dispatch(new ThreatDetected($result));
        }
        $this->logger->record($result);

        return $result;
    }

    public function guardDocument(string $document, ?ScanContext $context = null): string
    {
        $result = $this->sanitizeDocument($document, $context);

        if ($result->blocked()) {
            throw new RagInjectionException(
                'FlareShield blocked a poisoned RAG document (score=' . $result->score . ').',
                $result,
            );
        }

        return $result->safeContent();
    }

    /**
     * Authorize a tool call. Throws ToolPermissionException on denial.
     */
    public function authorizeTool(string $tool, array $arguments = [], ?ScanContext $context = null): bool
    {
        $context ??= ScanContext::default();

        /** @var ToolPolicy $policy */
        $policy = $this->container->make(ToolPolicy::class);

        if (! $policy->authorize($tool, $arguments, $context)) {
            $this->events->dispatch(new ToolCallBlocked($tool, $arguments, $context, 'policy_denied'));

            throw new ToolPermissionException("FlareShield denied tool call: {$tool}.");
        }

        return true;
    }

    public function toolRequiresConfirmation(string $tool): bool
    {
        /** @var ToolPolicy $policy */
        $policy = $this->container->make(ToolPolicy::class);

        return $policy->requiresConfirmation($tool);
    }

    /**
     * @return Threat[]
     */
    protected function runScanners(string $input, ScanContext $context, array $config): array
    {
        $scanners = (array) ($config['scanners'] ?? []);
        $threats  = [];

        foreach ($scanners as $class) {
            /** @var Scanner $scanner */
            $scanner = $this->container->make($class);
            foreach ($scanner->scan($input, $context) as $threat) {
                $threats[] = $threat;
            }
        }

        return $threats;
    }

    protected function riskEngine(array $config): RiskEngine
    {
        if ($this->container->bound(RiskEngine::class)) {
            return $this->container->make(RiskEngine::class);
        }

        return new DefaultRiskEngine(
            (array) ($config['weights'] ?? []),
            (array) ($config['thresholds'] ?? []),
            (string) ($config['level'] ?? 'balanced'),
        );
    }

    /**
     * Compute the effective config, applying any per-agent overrides.
     */
    protected function resolvedConfig(): array
    {
        $config = $this->baseConfig;

        if ($this->agent !== null && isset($config['agents'][$this->agent])) {
            $config = array_replace_recursive($config, (array) $config['agents'][$this->agent]);
        }

        return $config;
    }
}
