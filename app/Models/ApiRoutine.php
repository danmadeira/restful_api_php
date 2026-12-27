<?php

declare(strict_types=1);

namespace App\Models;

final readonly class ApiRoutine
{
    public function __construct(
        public int $id,
        public int $endpointMethodId,
        public int $version,
        public ?string $sourceCode,
        public ?string $scriptPath,
        public bool $isActive,
        public ?int $createdBy,
        public string $createdAt,
        public ?string $createdByUsername = null,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $sourceCode = isset($row['source_code']) && is_string($row['source_code']) ? $row['source_code'] : null;
        $scriptPath = isset($row['script_path']) && is_string($row['script_path']) && $row['script_path'] !== ''
            ? $row['script_path']
            : null;
        $createdBy = isset($row['created_by']) && $row['created_by'] !== null ? (int) $row['created_by'] : null;
        $createdByUsername = isset($row['created_by_username']) && is_string($row['created_by_username']) && $row['created_by_username'] !== ''
            ? $row['created_by_username']
            : null;

        return new self(
            id: (int) ($row['id'] ?? 0),
            endpointMethodId: (int) ($row['endpoint_method_id'] ?? 0),
            version: (int) ($row['version'] ?? 1),
            sourceCode: $sourceCode,
            scriptPath: $scriptPath,
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdBy: $createdBy,
            createdAt: (string) ($row['created_at'] ?? ''),
            createdByUsername: $createdByUsername,
        );
    }
}
