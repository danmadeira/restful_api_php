<?php

declare(strict_types=1);

namespace App\Core;

final class Session
{
    private const string LAST_ACTIVITY_KEY = '_session_last_activity';
    private const string FLASH_KEY = '_session_flash';

    private bool $started = false;

    /** @var array<string, mixed> */
    private array $memoryStore = [];

    public function __construct(
        private readonly int $idleTimeoutSeconds = 1800,
        private readonly string $cookieName = 'api_builder_sid',
        private readonly bool $useNativeSession = true,
        private readonly string $cookiePath = '/',
    ) {
    }

    public function start(bool $isHttps = false): void
    {
        if ($this->started) {
            return;
        }

        if (!$this->useNativeSession) {
            $this->started = true;
            $this->enforceIdleTimeout();
            return;
        }

        if (session_status() === PHP_SESSION_NONE) {
            ini_set('session.use_strict_mode', '1');
            ini_set('session.use_only_cookies', '1');
            ini_set('session.use_trans_sid', '0');

            session_name($this->cookieName);
            $normalizedCookiePath = Request::normalizeBasePath($this->cookiePath);
            $resolvedCookiePath = $normalizedCookiePath !== '' ? $normalizedCookiePath : '/';
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => $resolvedCookiePath,
                'domain' => '',
                'secure' => $isHttps,
                'httponly' => true,
                'samesite' => 'Strict',
            ]);

            session_start();
        }

        $this->started = true;
        $this->enforceIdleTimeout();
    }

    public function isStarted(): bool
    {
        return $this->started;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->ensureStarted();

        if (!$this->useNativeSession) {
            return $this->memoryStore[$key] ?? $default;
        }

        return $_SESSION[$key] ?? $default;
    }

    public function set(string $key, mixed $value): void
    {
        $this->ensureStarted();

        if (!$this->useNativeSession) {
            $this->memoryStore[$key] = $value;
            return;
        }

        $_SESSION[$key] = $value;
    }

    public function has(string $key): bool
    {
        $this->ensureStarted();

        if (!$this->useNativeSession) {
            return array_key_exists($key, $this->memoryStore);
        }

        return array_key_exists($key, $_SESSION);
    }

    public function remove(string $key): void
    {
        $this->ensureStarted();

        if (!$this->useNativeSession) {
            unset($this->memoryStore[$key]);
            return;
        }

        unset($_SESSION[$key]);
    }

    public function regenerate(): void
    {
        $this->ensureStarted();

        if ($this->useNativeSession && session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }

        $this->set(self::LAST_ACTIVITY_KEY, time());
    }

    public function destroy(): void
    {
        if (!$this->useNativeSession) {
            $this->memoryStore = [];
            $this->started = false;
            return;
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            $_SESSION = [];

            $params = session_get_cookie_params();
            if (!headers_sent()) {
                setcookie(
                    session_name(),
                    '',
                    [
                        'expires' => time() - 42000,
                        'path' => $params['path'] ?: '/',
                        'domain' => $params['domain'] ?: '',
                        'secure' => (bool) $params['secure'],
                        'httponly' => (bool) $params['httponly'],
                        'samesite' => $params['samesite'] ?: 'Strict',
                    ]
                );
            }

            session_destroy();
        }

        $this->started = false;
    }

    public function flash(string $key, string $message): void
    {
        $flashes = $this->get(self::FLASH_KEY, []);
        if (!is_array($flashes)) {
            $flashes = [];
        }

        $flashes[$key] = $message;
        $this->set(self::FLASH_KEY, $flashes);
    }

    public function getFlash(string $key): ?string
    {
        $flashes = $this->get(self::FLASH_KEY, []);
        if (!is_array($flashes) || !isset($flashes[$key]) || !is_string($flashes[$key])) {
            return null;
        }

        $message = $flashes[$key];
        unset($flashes[$key]);
        $this->set(self::FLASH_KEY, $flashes);

        return $message;
    }

    /**
     * @return array<string, string>
     */
    public function pullAllFlashes(): array
    {
        $flashes = $this->get(self::FLASH_KEY, []);
        $this->remove(self::FLASH_KEY);

        if (!is_array($flashes)) {
            return [];
        }

        $result = [];
        foreach ($flashes as $key => $value) {
            if (is_string($key) && is_string($value)) {
                $result[$key] = $value;
            }
        }

        return $result;
    }

    private function ensureStarted(): void
    {
        if (!$this->started) {
            $this->start(false);
        }
    }

    private function enforceIdleTimeout(): void
    {
        if ($this->idleTimeoutSeconds <= 0) {
            return;
        }

        $now = time();
        $lastActivity = $this->useNativeSession
            ? ($_SESSION[self::LAST_ACTIVITY_KEY] ?? null)
            : ($this->memoryStore[self::LAST_ACTIVITY_KEY] ?? null);

        if (is_int($lastActivity) && ($now - $lastActivity) > $this->idleTimeoutSeconds) {
            if ($this->useNativeSession) {
                $_SESSION = [];
                if (session_status() === PHP_SESSION_ACTIVE) {
                    session_regenerate_id(true);
                }
            } else {
                $this->memoryStore = [];
            }
        }

        if ($this->useNativeSession) {
            $_SESSION[self::LAST_ACTIVITY_KEY] = $now;
        } else {
            $this->memoryStore[self::LAST_ACTIVITY_KEY] = $now;
        }
    }
}
