<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class AuditLogRepository implements AuditRecorderInterface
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

    /** @var list<string> */
    private array $sensitiveLiterals;

    /**
     * @param list<string> $sensitiveLiterals Valores literais que nunca podem aparecer em texto claro em audit_logs
     */
    public function __construct(
        private Database $database,
        array $sensitiveLiterals = [],
    ) {
        $filtered = [];
        foreach ($sensitiveLiterals as $literal) {
            if (strlen($literal) >= 8) {
                $filtered[] = $literal;
            }
        }
        $this->sensitiveLiterals = $filtered;
    }

    /**
     * @param array<string, mixed> $details
     */
    public function record(
        ?int $userId,
        string $action,
        string $entityType,
        ?string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        $detailsJson = null;
        if ($details !== []) {
            $sanitized = self::redactDetails($details, $this->sensitiveLiterals);
            $encoded = json_encode($sanitized, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($encoded !== false) {
                $detailsJson = $encoded;
            }
        }

        $stmt = $this->pdo()->prepare(
            'INSERT INTO audit_logs (user_id, action, entity_type, entity_id, details_json, ip_address)
             VALUES (:user_id, :action, :entity_type, :entity_id, :details_json, :ip_address)'
        );
        $stmt->execute([
            'user_id' => $userId,
            'action' => substr($action, 0, 100),
            'entity_type' => substr($entityType, 0, 80),
            'entity_id' => $entityId !== null ? substr($entityId, 0, 80) : null,
            'details_json' => $detailsJson,
            'ip_address' => substr($ipAddress, 0, 45),
        ]);
    }

    /**
     * Remove valores sensíveis (senhas, segredos, tokens, headers Authorization/Cookie e literais) antes da persistência.
     *
     * @param array<mixed, mixed> $details
     * @param list<string> $sensitiveLiterals
     * @return array<mixed, mixed>
     */
    public static function redactDetails(array $details, array $sensitiveLiterals = []): array
    {
        $sanitized = [];

        foreach ($details as $key => $value) {
            $keyLower = strtolower((string) $key);
            if (self::isSensitiveKey($keyLower)) {
                $sanitized[$key] = '[REDACTED]';
                continue;
            }

            if (is_array($value)) {
                $sanitized[$key] = self::redactDetails($value, $sensitiveLiterals);
                continue;
            }

            if (is_string($value)) {
                $sanitized[$key] = self::redactString($value, $sensitiveLiterals);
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

    private static function isSensitiveKey(string $key): bool
    {
        foreach (self::SENSITIVE_KEY_FRAGMENTS as $fragment) {
            if (str_contains($key, $fragment)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<string> $sensitiveLiterals
     */
    private static function redactString(string $input, array $sensitiveLiterals = []): string
    {
        $output = $input;

        foreach ($sensitiveLiterals as $literal) {
            if (strlen($literal) >= 8) {
                $output = str_replace($literal, '[REDACTED]', $output);
            }
        }

        $output = preg_replace('/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+\/=]+/i', '$1 [REDACTED]', $output) ?? $output;
        $output = preg_replace('/(Authorization\s*:\s*)[^\r\n]+/i', '$1[REDACTED]', $output) ?? $output;
        $output = preg_replace('/(Cookie\s*:\s*)[^\r\n]+/i', '$1[REDACTED]', $output) ?? $output;

        return $output;
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
