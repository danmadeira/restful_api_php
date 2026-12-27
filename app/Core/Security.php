<?php

declare(strict_types=1);

namespace App\Core;

final class Security
{
    private ?string $cspNonce = null;

    public function escape(mixed $value): string
    {
        if ($value === null) {
            return '';
        }

        if (is_bool($value)) {
            return $value ? '1' : '0';
        }

        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public function getCspNonce(): string
    {
        if ($this->cspNonce === null) {
            $this->cspNonce = base64_encode(random_bytes(16));
        }

        return $this->cspNonce;
    }

    /**
     * @return array<string, string>
     */
    public function buildHeaders(bool $isHttps, bool $includeScriptNonce = false): array
    {
        $scriptSrc = $includeScriptNonce
            ? sprintf("'self' 'nonce-%s'", $this->getCspNonce())
            : "'self'";

        $cspDirectives = [
            "default-src 'self'",
            "script-src {$scriptSrc}",
            "style-src 'self'",
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
        ];

        $headers = [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'X-Permitted-Cross-Domain-Policies' => 'none',
            'Content-Security-Policy' => implode('; ', $cspDirectives),
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'geolocation=(), microphone=(), camera=(), payment=()',
        ];

        if ($isHttps) {
            $headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
        }

        return $headers;
    }

    public function applyHeaders(Response $response, bool $isHttps, bool $includeScriptNonce = false): Response
    {
        $headers = $this->buildHeaders($isHttps, $includeScriptNonce);

        $contentType = strtolower($response->header('Content-Type') ?? '');
        if (str_contains($contentType, 'text/html') && $response->header('Cache-Control') === null) {
            $headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
            $headers['Pragma'] = 'no-cache';
        }

        return $response->withHeaders($headers);
    }

    public function isValidSqlIdentifier(string $identifier): bool
    {
        return preg_match('/^[a-zA-Z0-9_]{1,64}$/', $identifier) === 1;
    }

    public function isPathWithinDirectory(string $filePath, string $baseDirectory): bool
    {
        $realBase = realpath($baseDirectory);
        $realFile = realpath($filePath);

        if ($realBase === false || $realFile === false) {
            return false;
        }

        $normalizedBase = rtrim($realBase, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

        return str_starts_with($realFile, $normalizedBase);
    }
}
