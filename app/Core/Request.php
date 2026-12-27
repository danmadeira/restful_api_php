<?php

declare(strict_types=1);

namespace App\Core;

final readonly class Request
{
    /** @var list<string> */
    private const array OVERRIDABLE_METHODS = ['PUT', 'PATCH', 'DELETE'];

    /**
     * @param array<string, mixed> $query
     * @param array<string, mixed> $bodyParams
     * @param array<string, string> $headers
     * @param array<string, string> $cookies
     * @param array<string, mixed> $files
     */
    private function __construct(
        public string $method,
        public string $rawMethod,
        public string $path,
        public array $query,
        public array $bodyParams,
        public string $rawBody,
        public array $headers,
        public array $cookies,
        public array $files,
        public string $clientIp,
        public bool $isHttps,
        public bool $bodyTooLarge,
        public bool $hasInvalidJson,
        public string $basePath = '',
    ) {
    }

    /**
     * @param list<string> $trustedProxies
     */
    public static function fromGlobals(
        array $trustedProxies = [],
        int $maxBodyBytes = 1048576,
        string $basePath = '',
    ): self {
        $rawMethod = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $requestUri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $headers = self::extractHeadersFromServer($_SERVER);

        $rawBody = '';
        $bodyTooLarge = false;

        $contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? $headers['content-length'] ?? 0);
        if ($maxBodyBytes > 0 && $contentLength > $maxBodyBytes) {
            $bodyTooLarge = true;
        } else {
            $stream = fopen('php://input', 'rb');
            if ($stream !== false) {
                $chunk = $maxBodyBytes > 0
                    ? stream_get_contents($stream, $maxBodyBytes + 1)
                    : stream_get_contents($stream);
                fclose($stream);

                if (is_string($chunk)) {
                    if ($maxBodyBytes > 0 && strlen($chunk) > $maxBodyBytes) {
                        $bodyTooLarge = true;
                    } else {
                        $rawBody = $chunk;
                    }
                }
            }
        }

        $remoteAddr = (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
        $directHttps = self::detectDirectHttps($_SERVER);

        $cookies = [];
        foreach ($_COOKIE as $k => $v) {
            if (is_string($k) && is_string($v)) {
                $cookies[$k] = $v;
            }
        }

        return self::create(
            method: $rawMethod,
            uri: $requestUri,
            query: $_GET,
            bodyParams: $_POST,
            headers: $headers,
            rawBody: $rawBody,
            remoteAddr: $remoteAddr,
            isHttps: $directHttps,
            trustedProxies: $trustedProxies,
            cookies: $cookies,
            files: $_FILES,
            maxBodyBytes: $maxBodyBytes,
            bodyTooLarge: $bodyTooLarge,
            basePath: $basePath,
        );
    }

    /**
     * @param array<string, mixed> $query
     * @param array<string, mixed> $bodyParams
     * @param array<string, string> $headers
     * @param list<string> $trustedProxies
     * @param array<string, string> $cookies
     * @param array<string, mixed> $files
     */
    public static function create(
        string $method,
        string $uri,
        array $query = [],
        array $bodyParams = [],
        array $headers = [],
        string $rawBody = '',
        string $remoteAddr = '127.0.0.1',
        bool $isHttps = false,
        array $trustedProxies = [],
        array $cookies = [],
        array $files = [],
        int $maxBodyBytes = 1048576,
        bool $bodyTooLarge = false,
        string $basePath = '',
    ): self {
        $normalizedHeaders = [];
        foreach ($headers as $name => $value) {
            $normalizedHeaders[strtolower(trim($name))] = trim($value);
        }

        if (!$bodyTooLarge && $maxBodyBytes > 0 && strlen($rawBody) > $maxBodyBytes) {
            $bodyTooLarge = true;
            $rawBody = '';
        }

        $normalizedBasePath = self::normalizeBasePath($basePath);
        $parsedPath = parse_url($uri, PHP_URL_PATH);
        $rawPath = self::normalizePath(is_string($parsedPath) ? $parsedPath : '/');
        $path = $rawPath;

        if ($normalizedBasePath !== '') {
            if ($rawPath === $normalizedBasePath) {
                $path = '/';
            } elseif (str_starts_with($rawPath, $normalizedBasePath . '/')) {
                $path = self::normalizePath(substr($rawPath, strlen($normalizedBasePath)));
            }
        }

        $parsedBody = $bodyParams;
        $hasInvalidJson = false;
        $contentType = strtolower($normalizedHeaders['content-type'] ?? '');
        $isJsonContentType = str_contains($contentType, 'application/json');

        if (!$bodyTooLarge && $rawBody !== '' && $isJsonContentType) {
            $decoded = json_decode($rawBody, true);
            if (json_last_error() !== JSON_ERROR_NONE) {
                $hasInvalidJson = true;
            } elseif (is_array($decoded)) {
                $parsedBody = $decoded;
            }
        } elseif (!$bodyTooLarge && $parsedBody === [] && $rawBody !== '' && str_contains($contentType, 'application/x-www-form-urlencoded')) {
            parse_str($rawBody, $formDecoded);
            if (is_array($formDecoded)) {
                $parsedBody = $formDecoded;
            }
        }

        $rawMethod = strtoupper(trim($method)) ?: 'GET';
        $effectiveMethod = $rawMethod;
        $isApiOrOAuthRoute = str_starts_with($path, '/api/') || $path === '/api' || str_starts_with($path, '/oauth/');
        if (
            $rawMethod === 'POST'
            && !$isJsonContentType
            && !$isApiOrOAuthRoute
            && isset($parsedBody['_method'])
            && is_string($parsedBody['_method'])
        ) {
            $candidate = strtoupper(trim($parsedBody['_method']));
            if (in_array($candidate, self::OVERRIDABLE_METHODS, true)) {
                $effectiveMethod = $candidate;
            }
        }

        $isTrustedProxy = $trustedProxies !== [] && in_array($remoteAddr, $trustedProxies, true);

        $clientIp = $remoteAddr;
        if ($isTrustedProxy && isset($normalizedHeaders['x-forwarded-for'])) {
            $forwarded = explode(',', $normalizedHeaders['x-forwarded-for']);
            $candidateIp = trim($forwarded[0] ?? '');
            if ($candidateIp !== '' && filter_var($candidateIp, FILTER_VALIDATE_IP) !== false) {
                $clientIp = $candidateIp;
            }
        }

        $resolvedHttps = $isHttps;
        if ($isTrustedProxy && isset($normalizedHeaders['x-forwarded-proto'])) {
            $proto = strtolower(trim(explode(',', $normalizedHeaders['x-forwarded-proto'])[0] ?? ''));
            $resolvedHttps = ($proto === 'https');
        }

        return new self(
            method: $effectiveMethod,
            rawMethod: $rawMethod,
            path: $path,
            query: $query,
            bodyParams: $parsedBody,
            rawBody: $rawBody,
            headers: $normalizedHeaders,
            cookies: $cookies,
            files: $files,
            clientIp: $clientIp,
            isHttps: $resolvedHttps,
            bodyTooLarge: $bodyTooLarge,
            hasInvalidJson: $hasInvalidJson,
            basePath: $normalizedBasePath,
        );
    }

    public static function normalizePath(string $path): string
    {
        $collapsed = preg_replace('#/+#', '/', '/' . ltrim($path, '/')) ?? '/';
        if ($collapsed !== '/' && str_ends_with($collapsed, '/')) {
            $collapsed = rtrim($collapsed, '/');
        }

        return $collapsed === '' ? '/' : $collapsed;
    }

    public static function normalizeBasePath(string $basePath): string
    {
        $trimmed = trim($basePath);
        if ($trimmed === '' || $trimmed === '/') {
            return '';
        }

        $collapsed = preg_replace('#/+#', '/', '/' . ltrim($trimmed, '/')) ?? '';
        $collapsed = rtrim($collapsed, '/');

        return $collapsed === '' ? '' : $collapsed;
    }

    /**
     * Detecta o subcaminho base a partir de SCRIPT_NAME quando servido por Apache Alias/subdiretório.
     *
     * @param array<string, mixed> $server
     */
    public static function detectBasePathFromScriptName(array $server): string
    {
        $scriptName = isset($server['SCRIPT_NAME']) && is_string($server['SCRIPT_NAME'])
            ? str_replace('\\', '/', $server['SCRIPT_NAME'])
            : '';

        if ($scriptName === '' || !str_ends_with($scriptName, '/index.php')) {
            return '';
        }

        $dir = substr($scriptName, 0, -strlen('/index.php'));

        return self::normalizeBasePath($dir);
    }

    public function header(string $name, ?string $default = null): ?string
    {
        return $this->headers[strtolower(trim($name))] ?? $default;
    }

    public function bearerToken(): ?string
    {
        $authHeader = $this->header('authorization');
        if ($authHeader === null) {
            return null;
        }

        if (preg_match('/^Bearer\s+(.+)$/i', $authHeader, $matches) !== 1) {
            return null;
        }

        $token = trim($matches[1]);

        return $token !== '' ? $token : null;
    }

    public function queryParam(string $key, mixed $default = null): mixed
    {
        return $this->query[$key] ?? $default;
    }

    public function input(string $key, mixed $default = null): mixed
    {
        return $this->bodyParams[$key] ?? $default;
    }

    public function isJsonRequest(): bool
    {
        return str_contains(strtolower($this->header('content-type', '') ?? ''), 'application/json');
    }

    public function expectsJson(): bool
    {
        if (str_starts_with($this->path, '/api/') || $this->path === '/api' || str_starts_with($this->path, '/oauth/')) {
            return true;
        }

        $accept = strtolower($this->header('accept', '') ?? '');

        return str_contains($accept, 'application/json');
    }

    /**
     * @param array<string, mixed> $server
     * @return array<string, string>
     */
    private static function extractHeadersFromServer(array $server): array
    {
        $headers = [];

        if (function_exists('getallheaders')) {
            $allHeaders = getallheaders();
            if (is_array($allHeaders)) {
                foreach ($allHeaders as $name => $value) {
                    if (is_string($name) && is_string($value)) {
                        $headers[strtolower($name)] = $value;
                    }
                }
            }
        }

        foreach ($server as $key => $value) {
            if (!is_string($value)) {
                continue;
            }

            if (str_starts_with($key, 'HTTP_')) {
                $headerName = strtolower(str_replace('_', '-', substr($key, 5)));
                $headers[$headerName] ??= $value;
            }
        }

        if (!isset($headers['content-type']) && isset($server['CONTENT_TYPE']) && is_string($server['CONTENT_TYPE'])) {
            $headers['content-type'] = $server['CONTENT_TYPE'];
        }

        if (!isset($headers['content-length']) && isset($server['CONTENT_LENGTH']) && is_string($server['CONTENT_LENGTH'])) {
            $headers['content-length'] = $server['CONTENT_LENGTH'];
        }

        if (!isset($headers['authorization'])) {
            if (isset($server['HTTP_AUTHORIZATION']) && is_string($server['HTTP_AUTHORIZATION'])) {
                $headers['authorization'] = $server['HTTP_AUTHORIZATION'];
            } elseif (isset($server['REDIRECT_HTTP_AUTHORIZATION']) && is_string($server['REDIRECT_HTTP_AUTHORIZATION'])) {
                $headers['authorization'] = $server['REDIRECT_HTTP_AUTHORIZATION'];
            }
        }

        return $headers;
    }

    /**
     * @param array<string, mixed> $server
     */
    private static function detectDirectHttps(array $server): bool
    {
        if (isset($server['HTTPS']) && is_string($server['HTTPS'])) {
            $https = strtolower($server['HTTPS']);
            if ($https !== '' && $https !== 'off') {
                return true;
            }
        }

        return isset($server['SERVER_PORT']) && (int) $server['SERVER_PORT'] === 443;
    }
}
