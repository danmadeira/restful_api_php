<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Models\AppSettingsStoreInterface;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use DateTimeZone;
use Throwable;

final class SettingsService
{
    /** @var array<string, string> */
    public const array DEFAULTS = [
        'app_name' => 'PHP RESTful API Builder',
        'timezone' => 'America/Sao_Paulo',
        'rate_limit_requests_per_minute' => '60',
        'login_max_attempts_per_15m' => '10',
        'oauth_token_ttl_seconds' => '3600',
        'cors_allowed_origins' => '*',
        'cors_allowed_methods' => 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        'cors_allowed_headers' => 'Authorization, Content-Type, Accept',
        'max_upload_kb' => '512',
        'max_payload_kb' => '1024',
        'routine_timeout_seconds' => '15',
        'log_retention_days' => '30',
        'session_idle_timeout_seconds' => '1800',
        'blocked_php_functions' => 'exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,eval,dl',
    ];

    /** @var list<string> */
    private const array ALLOWED_CORS_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'];

    /** @var ?array<string, string> */
    private ?array $cached = null;

    public function __construct(
        private readonly AppSettingsStoreInterface $store,
        private readonly AuditRecorderInterface $auditLog,
        private readonly Logger $logger,
        private readonly string $fallbackTimezone = 'America/Sao_Paulo',
    ) {
    }

    /**
     * Carrega todas as configurações mescladas com os valores padrão (com fallback seguro se o banco ainda não existir).
     *
     * @return array<string, string>
     */
    public function getAll(bool $forceReload = false): array
    {
        if ($this->cached !== null && !$forceReload) {
            return $this->cached;
        }

        $defaults = self::DEFAULTS;
        if ($this->fallbackTimezone !== '' && in_array($this->fallbackTimezone, DateTimeZone::listIdentifiers(), true)) {
            $defaults['timezone'] = $this->fallbackTimezone;
        }

        try {
            $stored = $this->store->findAll();
            $merged = $defaults;
            foreach ($defaults as $key => $defaultValue) {
                if (!array_key_exists($key, $stored)) {
                    continue;
                }
                if ($key === 'blocked_php_functions' || trim($stored[$key]) !== '') {
                    $merged[$key] = $stored[$key];
                }
            }
            $this->cached = $merged;
        } catch (Throwable) {
            $this->cached = $defaults;
        }

        return $this->cached;
    }

    public function appName(): string
    {
        return $this->getAll()['app_name'];
    }

    public function timezone(): string
    {
        $tz = $this->getAll()['timezone'];

        return in_array($tz, DateTimeZone::listIdentifiers(), true) ? $tz : 'UTC';
    }

    public function rateLimitRequestsPerMinute(): int
    {
        return $this->boundedInt('rate_limit_requests_per_minute', 5, 10000, 60);
    }

    public function loginMaxAttemptsPer15m(): int
    {
        return $this->boundedInt('login_max_attempts_per_15m', 3, 200, 10);
    }

    public function oauthTokenTtlSeconds(): int
    {
        return $this->boundedInt('oauth_token_ttl_seconds', 60, 86400 * 30, 3600);
    }

    public function corsAllowedOrigins(): string
    {
        return $this->getAll()['cors_allowed_origins'];
    }

    public function corsAllowedMethods(): string
    {
        return $this->getAll()['cors_allowed_methods'];
    }

    public function corsAllowedHeaders(): string
    {
        return $this->getAll()['cors_allowed_headers'];
    }

    public function maxUploadKb(): int
    {
        return $this->boundedInt('max_upload_kb', 16, 10240, 512);
    }

    public function maxPayloadKb(): int
    {
        return $this->boundedInt('max_payload_kb', 32, 10240, 1024);
    }

    public function routineTimeoutSeconds(): int
    {
        return $this->boundedInt('routine_timeout_seconds', 1, 120, 15);
    }

    public function logRetentionDays(): int
    {
        return $this->boundedInt('log_retention_days', 1, 3650, 30);
    }

    public function sessionIdleTimeoutSeconds(): int
    {
        return $this->boundedInt('session_idle_timeout_seconds', 300, 86400, 1800);
    }

    /**
     * @return list<string>
     */
    public function blockedPhpFunctions(): array
    {
        $raw = $this->getAll()['blocked_php_functions'];
        $parts = array_map(static fn (string $s): string => strtolower(trim($s)), explode(',', $raw));
        $valid = [];

        foreach ($parts as $fn) {
            if ($fn !== '' && preg_match('/^[a-z_][a-z0-9_]*$/', $fn) === 1) {
                $valid[] = $fn;
            }
        }

        return array_values(array_unique($valid));
    }

    /**
     * Valida e salva as configurações globais do sistema (exclusivo admin).
     *
     * @param array<string, mixed> $input
     * @return array{success: bool, errors: list<string>, settings: array<string, string>}
     */
    public function updateSettings(User $actor, array $input, string $clientIp): array
    {
        if (!$actor->role->canManageSettings()) {
            return [
                'success' => false,
                'errors' => ['Apenas administradores podem alterar as configurações globais.'],
                'settings' => $this->getAll(),
            ];
        }

        $errors = [];
        $normalized = [];

        $appName = trim((string) ($input['app_name'] ?? ''));
        if ($appName === '' || mb_strlen($appName, 'UTF-8') < 2 || mb_strlen($appName, 'UTF-8') > 120) {
            $errors[] = 'O nome da aplicação deve ter entre 2 e 120 caracteres.';
        } else {
            $normalized['app_name'] = $appName;
        }

        $timezone = trim((string) ($input['timezone'] ?? ''));
        if (!in_array($timezone, DateTimeZone::listIdentifiers(), true)) {
            $errors[] = 'Informe um fuso horário (timezone) IANA válido (ex.: America/Sao_Paulo ou UTC).';
        } else {
            $normalized['timezone'] = $timezone;
        }

        $normalized['rate_limit_requests_per_minute'] = $this->validateIntRange(
            $input['rate_limit_requests_per_minute'] ?? '',
            5,
            10000,
            'O rate limit da API deve estar entre 5 e 10.000 requisições por minuto.',
            $errors
        );

        $normalized['login_max_attempts_per_15m'] = $this->validateIntRange(
            $input['login_max_attempts_per_15m'] ?? '',
            3,
            200,
            'O limite de tentativas de login deve estar entre 3 e 200 por janela de 15 minutos.',
            $errors
        );

        $normalized['oauth_token_ttl_seconds'] = $this->validateIntRange(
            $input['oauth_token_ttl_seconds'] ?? '',
            60,
            2592000,
            'O tempo de vida do token OAuth2 deve estar entre 60 e 2.592.000 segundos (30 dias).',
            $errors
        );

        $normalized['max_upload_kb'] = $this->validateIntRange(
            $input['max_upload_kb'] ?? '',
            16,
            10240,
            'O limite máximo de upload de script deve estar entre 16 KB e 10.240 KB.',
            $errors
        );

        $normalized['max_payload_kb'] = $this->validateIntRange(
            $input['max_payload_kb'] ?? '',
            32,
            10240,
            'O limite máximo de payload JSON deve estar entre 32 KB e 10.240 KB.',
            $errors
        );

        $normalized['routine_timeout_seconds'] = $this->validateIntRange(
            $input['routine_timeout_seconds'] ?? '',
            1,
            120,
            'O tempo máximo de execução de rotinas deve estar entre 1 e 120 segundos.',
            $errors
        );

        $normalized['log_retention_days'] = $this->validateIntRange(
            $input['log_retention_days'] ?? '',
            1,
            3650,
            'A retenção de logs deve estar entre 1 e 3.650 dias.',
            $errors
        );

        $normalized['session_idle_timeout_seconds'] = $this->validateIntRange(
            $input['session_idle_timeout_seconds'] ?? '',
            300,
            86400,
            'O timeout de inatividade da sessão deve estar entre 300 segundos (5 min) e 86.400 segundos (24 h).',
            $errors
        );

        $corsOrigins = trim((string) ($input['cors_allowed_origins'] ?? ''));
        if ($corsOrigins === '' || str_contains($corsOrigins, "\r") || str_contains($corsOrigins, "\n") || strlen($corsOrigins) > 500) {
            $errors[] = 'CORS Allowed Origins inválido (não pode estar vazio nem conter quebras de linha).';
        } elseif ($corsOrigins !== '*' && filter_var($corsOrigins, FILTER_VALIDATE_URL) === false) {
            $errors[] = 'CORS Allowed Origins deve ser "*" ou uma URL de origem válida (ex.: https://app.exemplo.com).';
        } else {
            $normalized['cors_allowed_origins'] = $corsOrigins;
        }

        $corsMethodsRaw = trim((string) ($input['cors_allowed_methods'] ?? ''));
        $corsMethodsList = array_values(array_filter(array_map(
            static fn (string $m): string => strtoupper(trim($m)),
            explode(',', $corsMethodsRaw)
        )));
        $invalidMethods = array_diff($corsMethodsList, self::ALLOWED_CORS_METHODS);
        if ($corsMethodsList === [] || $invalidMethods !== []) {
            $errors[] = 'CORS Allowed Methods deve listar verbos HTTP válidos separados por vírgula (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD).';
        } else {
            $normalized['cors_allowed_methods'] = implode(', ', array_values(array_unique($corsMethodsList)));
        }

        $corsHeaders = trim((string) ($input['cors_allowed_headers'] ?? ''));
        if ($corsHeaders === '' || preg_match('/^[a-zA-Z0-9,\s_-]{1,500}$/', $corsHeaders) !== 1) {
            $errors[] = 'CORS Allowed Headers deve listar nomes válidos de cabeçalhos HTTP separados por vírgula.';
        } else {
            $headerList = array_values(array_filter(array_map('trim', explode(',', $corsHeaders))));
            $normalized['cors_allowed_headers'] = implode(', ', array_values(array_unique($headerList)));
        }

        $blockedRaw = trim((string) ($input['blocked_php_functions'] ?? ''));
        $blockedParts = array_values(array_filter(array_map(
            static fn (string $f): string => strtolower(trim($f)),
            explode(',', $blockedRaw)
        )));
        $invalidFunctions = [];
        foreach ($blockedParts as $fn) {
            if (preg_match('/^[a-z_][a-z0-9_]*$/', $fn) !== 1) {
                $invalidFunctions[] = $fn;
            }
        }
        if ($invalidFunctions !== []) {
            $errors[] = 'A lista de funções PHP bloqueadas contém identificadores inválidos.';
        } else {
            $normalized['blocked_php_functions'] = implode(',', array_values(array_unique($blockedParts)));
        }

        if ($errors !== []) {
            return [
                'success' => false,
                'errors' => $errors,
                'settings' => $this->getAll(),
            ];
        }

        $previous = $this->getAll(forceReload: true);
        $changedKeys = [];
        foreach ($normalized as $k => $v) {
            if (($previous[$k] ?? null) !== $v) {
                $changedKeys[] = $k;
            }
        }

        $this->store->upsertMany($normalized);
        $this->cached = $normalized;

        try {
            $this->auditLog->record(
                userId: $actor->id,
                action: 'settings.updated',
                entityType: 'app_settings',
                entityId: 'global',
                details: ['changed_keys' => $changedKeys],
                ipAddress: $clientIp,
            );
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria de configurações globais', [
                'error' => $e->getMessage(),
            ]);
        }

        return [
            'success' => true,
            'errors' => [],
            'settings' => $normalized,
        ];
    }

    private function boundedInt(string $key, int $min, int $max, int $default): int
    {
        $raw = $this->getAll()[$key] ?? (string) $default;
        if (!is_numeric($raw)) {
            return $default;
        }

        $value = (int) $raw;

        return max($min, min($max, $value));
    }

    /**
     * @param list<string> $errors
     */
    private function validateIntRange(mixed $raw, int $min, int $max, string $errorMessage, array &$errors): string
    {
        $str = trim((string) $raw);
        if (preg_match('/^\d+$/', $str) !== 1) {
            $errors[] = $errorMessage;

            return '';
        }

        $val = (int) $str;
        if ($val < $min || $val > $max) {
            $errors[] = $errorMessage;

            return '';
        }

        return (string) $val;
    }
}
