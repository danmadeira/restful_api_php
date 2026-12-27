<?php

declare(strict_types=1);

namespace App\Core;

use RuntimeException;

final readonly class Response
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        private int $statusCode = 200,
        private array $headers = [],
        private string $body = '',
        private bool $basePathPrefixed = false,
    ) {
    }

    /**
     * @param array<string, string> $headers
     */
    public static function html(string $html, int $status = 200, array $headers = []): self
    {
        $merged = array_merge(['Content-Type' => 'text/html; charset=UTF-8'], $headers);

        return new self($status, $merged, $html);
    }

    /**
     * @param array<string, string> $headers
     */
    public static function text(string $content, int $status = 200, array $headers = []): self
    {
        $merged = array_merge(['Content-Type' => 'text/plain; charset=UTF-8'], $headers);

        return new self($status, $merged, $content);
    }

    /**
     * @param array<string, string> $headers
     */
    public static function json(mixed $data, int $status = 200, array $headers = []): self
    {
        $encoded = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            throw new RuntimeException('Falha ao serializar resposta JSON.');
        }

        $merged = array_merge(['Content-Type' => 'application/json; charset=UTF-8'], $headers);

        return new self($status, $merged, $encoded);
    }

    /**
     * @param array<string, string> $headers
     */
    public static function errorJson(string $errorCode, string $message, int $status, array $headers = []): self
    {
        return self::json(
            data: [
                'error' => $errorCode,
                'message' => $message,
                'status' => $status,
            ],
            status: $status,
            headers: $headers,
        );
    }

    public static function redirect(string $location, int $status = 302): self
    {
        $cleanLocation = str_replace(["\r", "\n", "\0"], '', trim($location));
        if (
            $cleanLocation === ''
            || str_starts_with($cleanLocation, '//')
            || str_starts_with($cleanLocation, '/\\')
            || str_starts_with($cleanLocation, '\\')
        ) {
            $cleanLocation = '/';
        }

        return new self($status, ['Location' => $cleanLocation], '');
    }

    /**
     * @param array<string, string> $headers
     */
    public static function noContent(array $headers = []): self
    {
        return new self(204, $headers, '');
    }

    public function withStatus(int $statusCode): self
    {
        return new self($statusCode, $this->headers, $this->body, $this->basePathPrefixed);
    }

    public function withHeader(string $name, string $value): self
    {
        $headers = $this->removeHeaderKeyCaseInsensitive($this->headers, $name);
        $headers[$name] = $value;
        $prefixed = strtolower($name) === 'location' ? false : $this->basePathPrefixed;

        return new self($this->statusCode, $headers, $this->body, $prefixed);
    }

    /**
     * @param array<string, string> $headers
     */
    public function withHeaders(array $headers): self
    {
        $merged = $this->headers;
        $prefixed = $this->basePathPrefixed;
        foreach ($headers as $name => $value) {
            $merged = $this->removeHeaderKeyCaseInsensitive($merged, $name);
            $merged[$name] = $value;
            if (strtolower($name) === 'location') {
                $prefixed = false;
            }
        }

        return new self($this->statusCode, $merged, $this->body, $prefixed);
    }

    public function withBasePathPrefix(string $basePath): self
    {
        if ($this->basePathPrefixed) {
            return $this;
        }

        $normalizedBase = Request::normalizeBasePath($basePath);
        if ($normalizedBase === '') {
            return $this;
        }

        $location = $this->header('Location');
        if ($location === null || $location === '' || !str_starts_with($location, '/')) {
            return $this;
        }

        if (str_starts_with($location, '//') || str_starts_with($location, '/\\')) {
            return $this;
        }

        $prefixed = $location === '/'
            ? $normalizedBase . '/'
            : $normalizedBase . $location;

        $headers = $this->removeHeaderKeyCaseInsensitive($this->headers, 'Location');
        $headers['Location'] = $prefixed;

        return new self($this->statusCode, $headers, $this->body, true);
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function removeHeaderKeyCaseInsensitive(array $headers, string $name): array
    {
        $target = strtolower($name);
        foreach (array_keys($headers) as $existingKey) {
            if (strtolower($existingKey) === $target) {
                unset($headers[$existingKey]);
            }
        }

        return $headers;
    }

    public function statusCode(): int
    {
        return $this->statusCode;
    }

    /**
     * @return array<string, string>
     */
    public function headers(): array
    {
        return $this->headers;
    }

    public function header(string $name): ?string
    {
        $target = strtolower($name);
        foreach ($this->headers as $key => $value) {
            if (strtolower($key) === $target) {
                return $value;
            }
        }

        return null;
    }

    public function body(): string
    {
        return $this->body;
    }

    public function send(): void
    {
        if (!headers_sent()) {
            if (function_exists('header_remove')) {
                header_remove('X-Powered-By');
            }
            http_response_code($this->statusCode);
            foreach ($this->headers as $name => $value) {
                $cleanName = str_replace(["\r", "\n"], '', $name);
                $cleanValue = str_replace(["\r", "\n"], '', $value);
                header($cleanName . ': ' . $cleanValue, true);
            }
        }

        if ($this->body !== '') {
            echo $this->body;
        }
    }
}
