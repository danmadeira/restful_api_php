<?php

declare(strict_types=1);

namespace App\Models;

final readonly class ApiEndpoint
{
    public function __construct(
        public int $id,
        public string $path,
        public ?string $description,
        public ?int $apiDatabaseId,
        public bool $isActive,
        public string $createdAt,
        public string $updatedAt,
        public ?string $databaseName = null,
        public int $methodCount = 0,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $description = isset($row['description']) && is_string($row['description']) && $row['description'] !== ''
            ? $row['description']
            : null;
        $apiDatabaseId = isset($row['api_database_id']) && $row['api_database_id'] !== null && $row['api_database_id'] !== ''
            ? (int) $row['api_database_id']
            : null;
        $databaseName = isset($row['database_label']) && is_string($row['database_label']) && $row['database_label'] !== ''
            ? $row['database_label']
            : null;

        return new self(
            id: (int) ($row['id'] ?? 0),
            path: (string) ($row['path'] ?? ''),
            description: $description,
            apiDatabaseId: $apiDatabaseId,
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdAt: (string) ($row['created_at'] ?? ''),
            updatedAt: (string) ($row['updated_at'] ?? ''),
            databaseName: $databaseName,
            methodCount: (int) ($row['method_count'] ?? 0),
        );
    }
}
