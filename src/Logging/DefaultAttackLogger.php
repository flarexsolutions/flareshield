<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Logging;

use FlareX\FlareShield\Contracts\AttackLogger;
use FlareX\FlareShield\Support\ScanResult;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Log\LogManager;
use Psr\Log\LoggerInterface;

class DefaultAttackLogger implements AttackLogger
{
    public function __construct(
        protected LogManager|LoggerInterface $log,
        protected Config $config,
    ) {
    }

    public function record(ScanResult $result): void
    {
        $cfg = (array) $this->config->get('flareshield.logging', []);
        if (! ($cfg['enabled'] ?? true)) {
            return;
        }

        if ($result->passed()) {
            return;
        }

        $channel = (string) ($cfg['channel'] ?? 'stack');
        $logger  = $this->log instanceof LogManager ? $this->log->channel($channel) : $this->log;

        $payload = $result->toArray();
        if ($cfg['log_payloads'] ?? false) {
            $payload['content_preview'] = mb_substr(
                $result->content,
                0,
                (int) ($cfg['truncate_at'] ?? 2000),
            );
        }

        $level = $result->blocked() ? 'warning' : 'notice';
        $logger->log($level, 'flareshield.threat', $payload);
    }
}
