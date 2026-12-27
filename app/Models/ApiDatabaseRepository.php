<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class ApiDatabaseRepository implements ApiDatabaseStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @return list<ApiDatabase>
     */
    public function findAllWithUsageCount(): array
    {
        $stmt = $this->pdo()->query(
            'SELECT d.id, d.name, d.host, d.port, d.database_name, d.username, d.password_encrypted,
                    d.charset, d.is_active, d.created_at, d.updated_at,
                    (
                        (SELECT COUNT(*) FROM api_endpoints e WHERE e.api_database_id = d.id)
                        + (SELECT COUNT(*) FROM api_endpoint_methods m WHERE m.api_database_id = d.id)
                    ) AS usage_count
             FROM api_databases d
             ORDER BY d.id ASC'
        );

        if ($stmt === false) {
            return [];
        }

        $items = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $items[] = ApiDatabase::fromRow($row);
            }
        }

        return $items;
    }

    public function findById(int $id): ?ApiDatabase
    {
        $stmt = $this->pdo()->prepare(
            'SELECT d.id, d.name, d.host, d.port, d.database_name, d.username, d.password_encrypted,
                    d.charset, d.is_active, d.created_at, d.updated_at,
                    (
                        (SELECT COUNT(*) FROM api_endpoints e WHERE e.api_database_id = d.id)
                        + (SELECT COUNT(*) FROM api_endpoint_methods m WHERE m.api_database_id = d.id)
                    ) AS usage_count
             FROM api_databases d
             WHERE d.id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();

        return is_array($row) ? ApiDatabase::fromRow($row) : null;
    }

    public function existsByName(string $name, ?int $excludeId = null): bool
    {
        $normalized = trim($name);

        if ($excludeId !== null) {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM api_databases WHERE name = :name AND id <> :exclude_id LIMIT 1'
            );
            $stmt->execute([
                'name' => $normalized,
                'exclude_id' => $excludeId,
            ]);
        } else {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM api_databases WHERE name = :name LIMIT 1'
            );
            $stmt->execute(['name' => $normalized]);
        }

        return $stmt->fetchColumn() !== false;
    }

    public function countUsage(int $id): int
    {
        $stmt = $this->pdo()->prepare(
            'SELECT
                (SELECT COUNT(*) FROM api_endpoints WHERE api_database_id = :id_endpoints)
                + (SELECT COUNT(*) FROM api_endpoint_methods WHERE api_database_id = :id_methods) AS total_usage'
        );
        $stmt->execute([
            'id_endpoints' => $id,
            'id_methods' => $id,
        ]);

        return (int) $stmt->fetchColumn();
    }

    public function create(
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $passwordEncrypted,
        string $charset,
        bool $isActive,
    ): int {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO api_databases
                (name, host, port, database_name, username, password_encrypted, charset, is_active)
             VALUES
                (:name, :host, :port, :database_name, :username, :password_encrypted, :charset, :is_active)'
        );
        $stmt->execute([
            'name' => trim($name),
            'host' => trim($host),
            'port' => $port,
            'database_name' => trim($databaseName),
            'username' => trim($username),
            'password_encrypted' => $passwordEncrypted,
            'charset' => $charset,
            'is_active' => $isActive ? 1 : 0,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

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
    ): void {
        $stmt = $this->pdo()->prepare(
            'UPDATE api_databases
             SET name = :name,
                 host = :host,
                 port = :port,
                 database_name = :database_name,
                 username = :username,
                 password_encrypted = :password_encrypted,
                 charset = :charset,
                 is_active = :is_active
             WHERE id = :id'
        );
        $stmt->execute([
            'name' => trim($name),
            'host' => trim($host),
            'port' => $port,
            'database_name' => trim($databaseName),
            'username' => trim($username),
            'password_encrypted' => $passwordEncrypted,
            'charset' => $charset,
            'is_active' => $isActive ? 1 : 0,
            'id' => $id,
        ]);
    }

    public function setActive(int $id, bool $isActive): void
    {
        $stmt = $this->pdo()->prepare('UPDATE api_databases SET is_active = :is_active WHERE id = :id');
        $stmt->execute([
            'is_active' => $isActive ? 1 : 0,
            'id' => $id,
        ]);
    }

    public function delete(int $id): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM api_databases WHERE id = :id');
        $stmt->execute(['id' => $id]);
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
