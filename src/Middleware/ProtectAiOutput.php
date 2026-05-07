<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Middleware;

use Closure;
use FlareX\FlareShield\Facades\FlareShield;
use FlareX\FlareShield\Support\ScanContext;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Middleware that validates AI-generated output on the way out.
 *
 * The middleware inspects JSON responses for a configurable field
 * (default: `reply` or `message` or `output`). It is non-invasive: if the
 * field cannot be located, the response passes through unchanged.
 */
class ProtectAiOutput
{
    public function handle(Request $request, Closure $next, string $field = 'reply', ?string $agent = null): Response
    {
        /** @var Response $response */
        $response = $next($request);

        if (! $response instanceof JsonResponse) {
            return $response;
        }

        $data = $response->getData(true);
        if (! is_array($data) || ! array_key_exists($field, $data) || ! is_string($data[$field])) {
            return $response;
        }

        $context = new ScanContext(
            agent: $agent,
            userId: optional($request->user())->getAuthIdentifier(),
            sessionId: $request->hasSession() ? $request->session()->getId() : null,
            ip: $request->ip(),
            surface: 'output',
        );

        $shield = $agent ? FlareShield::for($agent) : FlareShield::getFacadeRoot();
        $result = $shield->scanOutput($data[$field], $context);

        if ($result->blocked()) {
            return response()->json([
                'error'   => 'output_blocked',
                'message' => 'AI response was withheld by FlareShield.',
                'score'   => $result->score,
            ], 502);
        }

        if ($result->flagged()) {
            $data['_flareshield'] = [
                'flagged' => true,
                'score'   => $result->score,
            ];
            $response->setData($data);
        }

        return $response;
    }
}
