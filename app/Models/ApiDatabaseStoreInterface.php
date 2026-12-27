<?php

declare(strict_types=1);

namespace App\Models;

interface ApiDatabaseStoreInterface
{
    /**
     * @return list<ApiDatabase>
     */
    public function findAllWithUsageCount(): array;

    public function findById(int $id): ?ApiDatabase;

    public function existsByName(string $name, ?int $excludeId = null): bool;

    public function countUsage(int $id): int;

    public function create(
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $passwordEncrypted,
        string $charset,
        bool $isActive,
    ): int;

    public function update(
        int $id,
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $passwordEncrypted,
        string $charset,
        bool $isActive,
    ): void;

    public function setActive(int $id, bool $isActive): void;

    public function delete(int $id): void;
}
