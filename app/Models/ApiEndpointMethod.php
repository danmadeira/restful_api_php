<?php

declare(strict_types=1);

namespace App\Models;

final readonly class ApiEndpointMethod
{
    /** @var list<string> */
    public const array ALLOWED_HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

    /** @var list<string> */
    public const array ALLOWED_ROUTINE_TYPES = ['inline_code', 'uploaded_script'];

    public function __construct(
        public int $id,
        public int $endpointId,
        public string $httpMethod,
        public ?int $apiDatabaseId,
        public bool $requiresOAuth,
        public ?string $requiredScope,
        public ?string $defaultHeadersJson,
        public string $routineType,
        public bool $isActive,
        public string $createdAt,
        public string $updatedAt,
        public ?string $databaseName = null,
        public ?int $activeRoutineVersion = null,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $apiDatabaseId = isset($row['api_database_id']) && $row['api_database_id'] !== null && $row['api_database_id'] !== ''
            ? (int) $row['api_database_id']
            : null;
        $requiredScope = isset($row['required_scope']) && is_string($row['required_scope']) && trim($row['required_scope']) !== ''
            ? trim($row['required_scope'])
            : null;
        $defaultHeadersJson = isset($row['default_headers_json']) && is_string($row['default_headers_json']) && trim($row['default_headers_json']) !== ''
            ? trim($row['default_headers_json'])
            : null;
        $databaseName = isset($row['database_label']) && is_string($row['database_label']) && $row['database_label'] !== ''
            ? $row['database_label']
            : null;
        $activeVersion = isset($row['active_routine_version']) && $row['active_routine_version'] !== null
            ? (int) $row['active_routine_version']
            : null;

        return new self(
            id: (int) ($row['id'] ?? 0),
            endpointId: (int) ($row['endpoint_id'] ?? 0),
            httpMethod: strtoupper((string) ($row['http_method'] ?? 'GET')),
            apiDatabaseId: $apiDatabaseId,
            requiresOAuth: ((int) ($row['requires_oauth'] ?? 0)) === 1,
            requiredScope: $requiredScope,
            defaultHeadersJson: $defaultHeadersJson,
            routineType: (string) ($row['routine_type'] ?? 'inline_code'),
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdAt: (string) ($row['created_at'] ?? ''),
            updatedAt: (string) ($row['updated_at'] ?? ''),
            databaseName: $databaseName,
            activeRoutineVersion: $activeVersion,
        );
    }

    /**
     * @return array<string, string>
     */
    public function parsedDefaultHeaders(): array
    {
        if ($this->defaultHeadersJson === null) {
            return [];
        }

        $decoded = json_decode($this->defaultHeadersJson, true);
        if (!is_array($decoded)) {
            return [];
        }

        $headers = [];
        foreach ($decoded as $name => $value) {
            if (is_string($name) && is_scalar($value) && trim($name) !== '') {
                $headers[trim($name)] = (string) $value;
            }
        }

        return $headers;
    }
}
