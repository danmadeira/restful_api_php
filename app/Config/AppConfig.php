<?php

declare(strict_types=1);

namespace App\Config;

final readonly class AppConfig
{
    /**
     * @param list<string> $trustedProxies
     */
    public function __construct(
        public string $appEnv,
        public bool $appDebug,
        public string $appUrl,
        public string $appTimezone,
        public string $encryptionKey,
        public string $dbHost,
        public int $dbPort,
        public string $dbName,
        public string $dbUser,
        public string $dbPass,
        public string $dbCharset,
        public array $trustedProxies,
        public string $basePath,
        public string $storagePath,
    ) {
    }

    /**
     * @param array<string, string> $env
     */
    public static function fromEnv(array $env, string $basePath): self
    {
        $normalizedBasePath = rtrim($basePath, '/\\');
        $rawProxies = trim($env['TRUSTED_PROXIES'] ?? '');
        $trustedProxies = [];

        if ($rawProxies !== '') {
            foreach (explode(',', $rawProxies) as $proxy) {
                $trimmed = trim($proxy);
                if ($trimmed !== '') {
                    $trustedProxies[] = $trimmed;
                }
            }
        }

        $port = (int) ($env['DB_PORT'] ?? '3306');
        if ($port <= 0 || $port > 65535) {
            $port = 3306;
        }

        $debugRaw = strtolower(trim($env['APP_DEBUG'] ?? 'false'));
        $isDebug = in_array($debugRaw, ['1', 'true', 'yes', 'on'], true);

        return new self(
            appEnv: trim($env['APP_ENV'] ?? 'production') ?: 'production',
            appDebug: $isDebug,
            appUrl: rtrim(trim($env['APP_URL'] ?? 'http://localhost:8000'), '/'),
            appTimezone: trim($env['APP_TIMEZONE'] ?? 'America/Sao_Paulo') ?: 'America/Sao_Paulo',
            encryptionKey: trim($env['APP_ENCRYPTION_KEY'] ?? ''),
            dbHost: trim($env['DB_HOST'] ?? '127.0.0.1') ?: '127.0.0.1',
            dbPort: $port,
            dbName: trim($env['DB_NAME'] ?? ''),
            dbUser: trim($env['DB_USER'] ?? ''),
            dbPass: $env['DB_PASS'] ?? '',
            dbCharset: trim($env['DB_CHARSET'] ?? 'utf8mb4') ?: 'utf8mb4',
            trustedProxies: $trustedProxies,
            basePath: $normalizedBasePath,
            storagePath: $normalizedBasePath . DIRECTORY_SEPARATOR . 'storage',
        );
    }

    public function isProduction(): bool
    {
        return strtolower($this->appEnv) === 'production';
    }

    public function baseUrlPath(): string
    {
        $parsedPath = parse_url($this->appUrl, PHP_URL_PATH);

        return self::normalizeBaseUrlPath(is_string($parsedPath) ? $parsedPath : '');
    }

    public static function normalizeBaseUrlPath(string $path): string
    {
        $trimmed = trim($path);
        if ($trimmed === '' || $trimmed === '/') {
            return '';
        }

        $collapsed = preg_replace('#/+#', '/', '/' . ltrim($trimmed, '/')) ?? '';
        $collapsed = rtrim($collapsed, '/');

        return $collapsed === '' ? '' : $collapsed;
    }

    public function hasValidEncryptionKey(): bool
    {
        return preg_match('/^[0-9a-fA-F]{64}$/', $this->encryptionKey) === 1;
    }

    public function installedLockPath(): string
    {
        return $this->storagePath . DIRECTORY_SEPARATOR . 'installed.lock';
    }

    public function isInstalled(): bool
    {
        return is_file($this->installedLockPath());
    }

    public function logsPath(): string
    {
        return $this->storagePath . DIRECTORY_SEPARATOR . 'logs';
    }

    public function scriptsPath(): string
    {
        return $this->storagePath . DIRECTORY_SEPARATOR . 'scripts';
    }

    public function tempPath(): string
    {
        return $this->storagePath . DIRECTORY_SEPARATOR . 'temp';
    }
}
