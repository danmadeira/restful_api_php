<?php

declare(strict_types=1);

namespace App\Models;

final readonly class User
{
    public function __construct(
        public int $id,
        public string $name,
        public string $username,
        public string $email,
        public string $passwordHash,
        public UserRole $role,
        public bool $isActive,
        public string $createdAt,
        public string $updatedAt,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $roleValue = is_string($row['role'] ?? null) ? $row['role'] : UserRole::Viewer->value;
        $role = UserRole::tryFrom($roleValue) ?? UserRole::Viewer;

        return new self(
            id: (int) ($row['id'] ?? 0),
            name: (string) ($row['name'] ?? ''),
            username: (string) ($row['username'] ?? ''),
            email: (string) ($row['email'] ?? ''),
            passwordHash: (string) ($row['password_hash'] ?? ''),
            role: $role,
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdAt: (string) ($row['created_at'] ?? ''),
            updatedAt: (string) ($row['updated_at'] ?? ''),
        );
    }
}
