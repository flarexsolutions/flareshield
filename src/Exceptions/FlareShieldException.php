<?php

declare(strict_types=1);

namespace FlareX\FlareShield\Exceptions;

use FlareX\FlareShield\Support\ScanResult;
use RuntimeException;

class FlareShieldException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly ?ScanResult $result = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    public function result(): ?ScanResult
    {
        return $this->result;
    }
}
