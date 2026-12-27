<?php

declare(strict_types=1);

namespace App\Models;

final readonly class ApiDatabase
{
    public function __construct(
        public int $id,
        public string $name,
        public string $host,
        public int $port,
        public string $databaseName,
        public string $username,
        public string $passwordEncrypted,
        public string $charset,
        public bool $isActive,
        public string $createdAt,
        public string $updatedAt,
        public int $usageCount = 0,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) ($row['id'] ?? 0),
            name: (string) ($row['name'] ?? ''),
            host: (string) ($row['host'] ?? ''),
            port: (int) ($row['port'] ?? 3306),
            databaseName: (string) ($row['database_name'] ?? ''),
            username: (string) ($row['username'] ?? ''),
            passwordEncrypted: (string) ($row['password_encrypted'] ?? ''),
            charset: (string) ($row['charset'] ?? 'utf8mb4'),
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdAt: (string) ($row['created_at'] ?? ''),
            updatedAt: (string) ($row['updated_at'] ?? ''),
            usageCount: (int) ($row['usage_count'] ?? 0),
        );
    }
}
