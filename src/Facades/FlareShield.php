<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Facades;

use FlareX\FlareShield\FlareShield as FlareShieldManager;
use FlareX\FlareShield\Support\ScanContext;
use FlareX\FlareShield\Support\ScanResult;
use Illuminate\Support\Facades\Facade;

/**
 * @method static FlareShieldManager for(string $agent)
 * @method static ScanResult scanPrompt(string $prompt, ?ScanContext $context = null)
 * @method static string guardPrompt(string $prompt, ?ScanContext $context = null)
 * @method static ScanResult scanOutput(string $output, ?ScanContext $context = null)
 * @method static string guardOutput(string $output, ?ScanContext $context = null)
 * @method static ScanResult sanitizeDocument(string $document, ?ScanContext $context = null)
 * @method static string guardDocument(string $document, ?ScanContext $context = null)
 * @method static bool authorizeTool(string $tool, array $arguments = [], ?ScanContext $context = null)
 * @method static bool toolRequiresConfirmation(string $tool)
 *
 * @see \FlareX\FlareShield\FlareShield
 */
class FlareShield extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return FlareShieldManager::class;
    }
}
