<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Middleware;

use Closure;
use FlareX\FlareShield\Facades\FlareShield;
use FlareX\FlareShield\Support\ScanContext;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Middleware that validates the user prompt on the way in.
 *
 * Usage:
 *   Route::post('/chat', [ChatController::class, 'send'])
 *       ->middleware(\FlareX\FlareShield\Middleware\ProtectAiPrompt::class . ':message,support-bot');
 *
 * Parameters:
 *   {input_field} – form / JSON field that contains the user prompt (default: "prompt")
 *   {agent}       – optional agent key (per-agent config override)
 */
class ProtectAiPrompt
{
    public function handle(Request $request, Closure $next, string $field = 'prompt', ?string $agent = null): Response
    {
        $prompt = (string) $request->input($field, '');
        if ($prompt === '') {
            return $next($request);
        }

        $context = new ScanContext(
            agent: $agent,
            userId: optional($request->user())->getAuthIdentifier(),
            sessionId: $request->hasSession() ? $request->session()->getId() : null,
            ip: $request->ip(),
            surface: 'prompt',
        );

        $shield = $agent ? FlareShield::for($agent) : FlareShield::getFacadeRoot();
        $result = $shield->scanPrompt($prompt, $context);

        if ($result->blocked()) {
            return response()->json([
                'error'   => 'prompt_blocked',
                'message' => 'Your message was blocked by FlareShield.',
                'score'   => $result->score,
                'reason'  => collect($result->threats)->pluck('type')->unique()->values(),
            ], 422);
        }

        // Stash the result so the controller can access it.
        $request->attributes->set('flareshield.prompt_result', $result);

        return $next($request);
    }
}
