<?php

declare(strict_types=1);

namespace App\Core;

use InvalidArgumentException;

final class Logger
{
    /** @var list<string> */
    private const array SENSITIVE_KEY_FRAGMENTS = [
        'password',
        'passwd',
        'passphrase',
        'db_pass',
        'secret',
        'token',
        'authorization',
        'cookie',
        'encryption_key',
        'csrf',
        'api_key',
        'private_key',
    ];

    private readonly string $logDir;

    /** @var list<string> */
    private readonly array $sensitiveLiterals;

    /**
     * @param list<string> $sensitiveLiterals Valores literais que nunca podem aparecer em texto claro nos logs
     */
    public function __construct(string $logDir, array $sensitiveLiterals = [])
    {
        $this->logDir = rtrim($logDir, '/\\');
        $filtered = [];

        foreach ($sensitiveLiterals as $literal) {
            if (strlen($literal) >= 8) {
                $filtered[] = $literal;
            }
        }

        $this->sensitiveLiterals = $filtered;
    }

    /**
     * @param array<string, mixed> $context
     */
    public function info(string $message, array $context = [], string $channel = 'app'): void
    {
        $this->log('INFO', $message, $context, $channel);
    }

    /**
     * @param array<string, mixed> $context
     */
    public function warning(string $message, array $context = [], string $channel = 'app'): void
    {
        $this->log('WARNING', $message, $context, $channel);
    }

    /**
     * @param array<string, mixed> $context
     */
    public function error(string $message, array $context = [], string $channel = 'error'): void
    {
        $this->log('ERROR', $message, $context, $channel);
    }

    /**
     * @param array<string, mixed> $context
     */
    public function debug(string $message, array $context = [], string $channel = 'app'): void
    {
        $this->log('DEBUG', $message, $context, $channel);
    }

    /**
     * @param array<string, mixed> $context
     */
    public function log(string $level, string $message, array $context = [], string $channel = 'app'): void
    {
        if (preg_match('/^[a-zA-Z0-9_-]{1,32}$/', $channel) !== 1) {
            throw new InvalidArgumentException('Canal de log inválido.');
        }

        if (!is_dir($this->logDir)) {
            mkdir($this->logDir, 0750, true);
        }

        $sanitizedMessage = $this->redactString($message);
        $sanitizedContext = $this->redactContext($context);

        $entry = [
            'timestamp' => gmdate('c'),
            'level' => strtoupper($level),
            'message' => $sanitizedMessage,
        ];

        if ($sanitizedContext !== []) {
            $entry['context'] = $sanitizedContext;
        }

        $encoded = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            $encoded = sprintf(
                '{"timestamp":"%s","level":"%s","message":"Falha ao serializar evento de log"}',
                gmdate('c'),
                strtoupper($level)
            );
        }

        $filePath = $this->logDir . DIRECTORY_SEPARATOR . strtolower($channel) . '-' . gmdate('Y-m-d') . '.log';
        @file_put_contents($filePath, $encoded . PHP_EOL, FILE_APPEND | LOCK_EX);
    }

    /**
     * @param array<mixed, mixed> $context
     * @return array<mixed, mixed>
     */
    private function redactContext(array $context): array
    {
        $sanitized = [];

        foreach ($context as $key => $value) {
            $keyString = strtolower((string) $key);

            if ($this->isSensitiveKey($keyString)) {
                $sanitized[$key] = '[REDACTED]';
                continue;
            }

            if (is_array($value)) {
                $sanitized[$key] = $this->redactContext($value);
                continue;
            }

            if (is_string($value)) {
                $sanitized[$key] = $this->redactString($value);
                continue;
            }

            if (is_scalar($value) || $value === null) {
                $sanitized[$key] = $value;
                continue;
            }

            $sanitized[$key] = '[UNSERIALIZABLE:' . get_debug_type($value) . ']';
        }

        return $sanitized;
    }

    private function isSensitiveKey(string $key): bool
    {
        foreach (self::SENSITIVE_KEY_FRAGMENTS as $fragment) {
            if (str_contains($key, $fragment)) {
                return true;
            }
        }

        return false;
    }

    private function redactString(string $input): string
    {
        $output = $input;

        foreach ($this->sensitiveLiterals as $literal) {
            $output = str_replace($literal, '[REDACTED]', $output);
        }

        $output = preg_replace('/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+\/=]+/i', '$1 [REDACTED]', $output) ?? $output;
        $output = preg_replace('/(Authorization\s*:\s*)[^\r\n]+/i', '$1[REDACTED]', $output) ?? $output;
        $output = preg_replace('/(Cookie\s*:\s*)[^\r\n]+/i', '$1[REDACTED]', $output) ?? $output;

        return $output;
    }
}
