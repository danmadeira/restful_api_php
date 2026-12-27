<?php

declare(strict_types=1);

namespace App\Models;

interface UserStoreInterface
{
    public function findById(int $id): ?User;

    /**
     * @return list<User>
     */
    public function findAll(): array;

    public function countActiveAdmins(): int;

    public function existsByUsername(string $username, ?int $excludeUserId = null): bool;

    public function existsByEmail(string $email, ?int $excludeUserId = null): bool;

    public function create(
        string $name,
        string $username,
        string $email,
        string $passwordHash,
        UserRole $role,
        bool $isActive = true,
    ): int;

    public function update(
        int $userId,
        string $name,
        string $username,
        string $email,
        UserRole $role,
        bool $isActive,
    ): void;

    public function updatePassword(int $userId, string $newPasswordHash): void;

    public function setActive(int $userId, bool $isActive): void;

    public function delete(int $userId): void;
}
