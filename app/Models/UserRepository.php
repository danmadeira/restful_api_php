<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class UserRepository implements UserStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    public function findById(int $id): ?User
    {
        $stmt = $this->pdo()->prepare(
            'SELECT id, name, username, email, password_hash, role, is_active, created_at, updated_at
             FROM users
             WHERE id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();

        return is_array($row) ? User::fromRow($row) : null;
    }

    public function findByLogin(string $login): ?User
    {
        $normalized = trim($login);
        if ($normalized === '') {
            return null;
        }

        $stmt = $this->pdo()->prepare(
            'SELECT id, name, username, email, password_hash, role, is_active, created_at, updated_at
             FROM users
             WHERE username = :username OR email = :email
             LIMIT 1'
        );
        $stmt->execute([
            'username' => $normalized,
            'email' => strtolower($normalized),
        ]);
        $row = $stmt->fetch();

        return is_array($row) ? User::fromRow($row) : null;
    }

    /**
     * @return list<User>
     */
    public function findAll(): array
    {
        $stmt = $this->pdo()->query(
            'SELECT id, name, username, email, password_hash, role, is_active, created_at, updated_at
             FROM users
             ORDER BY id ASC'
        );

        if ($stmt === false) {
            return [];
        }

        $users = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $users[] = User::fromRow($row);
            }
        }

        return $users;
    }

    public function countAll(): int
    {
        $stmt = $this->pdo()->query('SELECT COUNT(*) FROM users');

        return $stmt !== false ? (int) $stmt->fetchColumn() : 0;
    }

    public function countActiveAdmins(): int
    {
        $stmt = $this->pdo()->prepare(
            'SELECT COUNT(*) FROM users WHERE role = :role AND is_active = 1'
        );
        $stmt->execute(['role' => UserRole::Admin->value]);

        return (int) $stmt->fetchColumn();
    }

    public function hasAnyUsers(): bool
    {
        return $this->countAll() > 0;
    }

    public function existsByUsername(string $username, ?int $excludeUserId = null): bool
    {
        $normalized = trim($username);

        if ($excludeUserId !== null) {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM users WHERE username = :username AND id <> :exclude_id LIMIT 1'
            );
            $stmt->execute([
                'username' => $normalized,
                'exclude_id' => $excludeUserId,
            ]);
        } else {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM users WHERE username = :username LIMIT 1'
            );
            $stmt->execute(['username' => $normalized]);
        }

        return $stmt->fetchColumn() !== false;
    }

    public function existsByEmail(string $email, ?int $excludeUserId = null): bool
    {
        $normalized = strtolower(trim($email));

        if ($excludeUserId !== null) {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM users WHERE email = :email AND id <> :exclude_id LIMIT 1'
            );
            $stmt->execute([
                'email' => $normalized,
                'exclude_id' => $excludeUserId,
            ]);
        } else {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM users WHERE email = :email LIMIT 1'
            );
            $stmt->execute(['email' => $normalized]);
        }

        return $stmt->fetchColumn() !== false;
    }

    public function create(
        string $name,
        string $username,
        string $email,
        string $passwordHash,
        UserRole $role,
        bool $isActive = true,
    ): int {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO users (name, username, email, password_hash, role, is_active)
             VALUES (:name, :username, :email, :password_hash, :role, :is_active)'
        );
        $stmt->execute([
            'name' => trim($name),
            'username' => trim($username),
            'email' => strtolower(trim($email)),
            'password_hash' => $passwordHash,
            'role' => $role->value,
            'is_active' => $isActive ? 1 : 0,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

    public function update(
        int $userId,
        string $name,
        string $username,
        string $email,
        UserRole $role,
        bool $isActive,
    ): void {
        $stmt = $this->pdo()->prepare(
            'UPDATE users
             SET name = :name,
                 username = :username,
                 email = :email,
                 role = :role,
                 is_active = :is_active
             WHERE id = :id'
        );
        $stmt->execute([
            'name' => trim($name),
            'username' => trim($username),
            'email' => strtolower(trim($email)),
            'role' => $role->value,
            'is_active' => $isActive ? 1 : 0,
            'id' => $userId,
        ]);
    }

    public function updatePassword(int $userId, string $newPasswordHash): void
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE users SET password_hash = :password_hash WHERE id = :id'
        );
        $stmt->execute([
            'password_hash' => $newPasswordHash,
            'id' => $userId,
        ]);
    }

    public function setActive(int $userId, bool $isActive): void
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE users SET is_active = :is_active WHERE id = :id'
        );
        $stmt->execute([
            'is_active' => $isActive ? 1 : 0,
            'id' => $userId,
        ]);
    }

    public function delete(int $userId): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM users WHERE id = :id');
        $stmt->execute(['id' => $userId]);
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
