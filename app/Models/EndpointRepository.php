<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class EndpointRepository implements EndpointStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @return list<ApiEndpoint>
     */
    public function findAllEndpoints(): array
    {
        $stmt = $this->pdo()->query(
            'SELECT e.id, e.path, e.description, e.api_database_id, e.is_active, e.created_at, e.updated_at,
                    d.name AS database_label,
                    (SELECT COUNT(*) FROM api_endpoint_methods m WHERE m.endpoint_id = e.id) AS method_count
             FROM api_endpoints e
             LEFT JOIN api_databases d ON d.id = e.api_database_id
             ORDER BY e.path ASC'
        );

        if ($stmt === false) {
            return [];
        }

        $list = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $list[] = ApiEndpoint::fromRow($row);
            }
        }

        return $list;
    }

    /**
     * @return list<ApiEndpoint>
     */
    public function findAllActiveEndpoints(): array
    {
        $stmt = $this->pdo()->query(
            'SELECT id, path, description, api_database_id, is_active, created_at, updated_at
             FROM api_endpoints
             WHERE is_active = 1
             ORDER BY path ASC'
        );

        if ($stmt === false) {
            return [];
        }

        $list = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $list[] = ApiEndpoint::fromRow($row);
            }
        }

        return $list;
    }

    public function findEndpointById(int $id): ?ApiEndpoint
    {
        $stmt = $this->pdo()->prepare(
            'SELECT e.id, e.path, e.description, e.api_database_id, e.is_active, e.created_at, e.updated_at,
                    d.name AS database_label,
                    (SELECT COUNT(*) FROM api_endpoint_methods m WHERE m.endpoint_id = e.id) AS method_count
             FROM api_endpoints e
             LEFT JOIN api_databases d ON d.id = e.api_database_id
             WHERE e.id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();

        return is_array($row) ? ApiEndpoint::fromRow($row) : null;
    }

    public function existsEndpointByPath(string $path, ?int $excludeId = null): bool
    {
        if ($excludeId !== null) {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM api_endpoints WHERE path = :path AND id <> :exclude_id LIMIT 1'
            );
            $stmt->execute(['path' => $path, 'exclude_id' => $excludeId]);
        } else {
            $stmt = $this->pdo()->prepare('SELECT 1 FROM api_endpoints WHERE path = :path LIMIT 1');
            $stmt->execute(['path' => $path]);
        }

        return $stmt->fetchColumn() !== false;
    }

    public function createEndpoint(string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): int
    {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO api_endpoints (path, description, api_database_id, is_active)
             VALUES (:path, :description, :api_database_id, :is_active)'
        );
        $stmt->execute([
            'path' => $path,
            'description' => $description,
            'api_database_id' => $apiDatabaseId,
            'is_active' => $isActive ? 1 : 0,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

    public function updateEndpoint(int $id, string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): void
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE api_endpoints
             SET path = :path,
                 description = :description,
                 api_database_id = :api_database_id,
                 is_active = :is_active
             WHERE id = :id'
        );
        $stmt->execute([
            'path' => $path,
            'description' => $description,
            'api_database_id' => $apiDatabaseId,
            'is_active' => $isActive ? 1 : 0,
            'id' => $id,
        ]);
    }

    public function setEndpointActive(int $id, bool $isActive): void
    {
        $stmt = $this->pdo()->prepare('UPDATE api_endpoints SET is_active = :is_active WHERE id = :id');
        $stmt->execute(['is_active' => $isActive ? 1 : 0, 'id' => $id]);
    }

    public function deleteEndpoint(int $id): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM api_endpoints WHERE id = :id');
        $stmt->execute(['id' => $id]);
    }

    /**
     * @return list<ApiEndpointMethod>
     */
    public function findMethodsByEndpointId(int $endpointId): array
    {
        $stmt = $this->pdo()->prepare(
            'SELECT m.id, m.endpoint_id, m.http_method, m.api_database_id, m.requires_oauth, m.required_scope,
                    m.default_headers_json, m.routine_type, m.is_active, m.created_at, m.updated_at,
                    d.name AS database_label,
                    (SELECT r.version FROM api_routines r WHERE r.endpoint_method_id = m.id AND r.is_active = 1 LIMIT 1) AS active_routine_version
             FROM api_endpoint_methods m
             LEFT JOIN api_databases d ON d.id = m.api_database_id
             WHERE m.endpoint_id = :endpoint_id
             ORDER BY FIELD(m.http_method, \'GET\', \'POST\', \'PUT\', \'PATCH\', \'DELETE\', \'OPTIONS\')'
        );
        $stmt->execute(['endpoint_id' => $endpointId]);

        $list = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $list[] = ApiEndpointMethod::fromRow($row);
            }
        }

        return $list;
    }

    /**
     * @return list<ApiEndpointMethod>
     */
    public function findAllActiveMethods(): array
    {
        $stmt = $this->pdo()->query(
            'SELECT m.id, m.endpoint_id, m.http_method, m.api_database_id, m.requires_oauth, m.required_scope,
                    m.default_headers_json, m.routine_type, m.is_active, m.created_at, m.updated_at,
                    d.name AS database_label,
                    NULL AS active_routine_version
             FROM api_endpoint_methods m
             INNER JOIN api_endpoints e ON e.id = m.endpoint_id
             LEFT JOIN api_databases d ON d.id = m.api_database_id
             WHERE e.is_active = 1 AND m.is_active = 1
             ORDER BY e.path ASC, FIELD(m.http_method, \'GET\', \'POST\', \'PUT\', \'PATCH\', \'DELETE\', \'OPTIONS\')'
        );

        if ($stmt === false) {
            return [];
        }

        $list = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $list[] = ApiEndpointMethod::fromRow($row);
            }
        }

        return $list;
    }

    public function findMethodById(int $methodId): ?ApiEndpointMethod
    {
        $stmt = $this->pdo()->prepare(
            'SELECT m.id, m.endpoint_id, m.http_method, m.api_database_id, m.requires_oauth, m.required_scope,
                    m.default_headers_json, m.routine_type, m.is_active, m.created_at, m.updated_at,
                    d.name AS database_label,
                    (SELECT r.version FROM api_routines r WHERE r.endpoint_method_id = m.id AND r.is_active = 1 LIMIT 1) AS active_routine_version
             FROM api_endpoint_methods m
             LEFT JOIN api_databases d ON d.id = m.api_database_id
             WHERE m.id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $methodId]);
        $row = $stmt->fetch();

        return is_array($row) ? ApiEndpointMethod::fromRow($row) : null;
    }

    public function existsMethod(int $endpointId, string $httpMethod, ?int $excludeMethodId = null): bool
    {
        if ($excludeMethodId !== null) {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM api_endpoint_methods
                 WHERE endpoint_id = :endpoint_id AND http_method = :http_method AND id <> :exclude_id
                 LIMIT 1'
            );
            $stmt->execute([
                'endpoint_id' => $endpointId,
                'http_method' => strtoupper($httpMethod),
                'exclude_id' => $excludeMethodId,
            ]);
        } else {
            $stmt = $this->pdo()->prepare(
                'SELECT 1 FROM api_endpoint_methods
                 WHERE endpoint_id = :endpoint_id AND http_method = :http_method
                 LIMIT 1'
            );
            $stmt->execute([
                'endpoint_id' => $endpointId,
                'http_method' => strtoupper($httpMethod),
            ]);
        }

        return $stmt->fetchColumn() !== false;
    }

    public function createMethod(
        int $endpointId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        ?string $requiredScope,
        ?string $defaultHeadersJson,
        string $routineType,
        bool $isActive,
    ): int {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO api_endpoint_methods
                (endpoint_id, http_method, api_database_id, requires_oauth, required_scope, default_headers_json, routine_type, is_active)
             VALUES
                (:endpoint_id, :http_method, :api_database_id, :requires_oauth, :required_scope, :default_headers_json, :routine_type, :is_active)'
        );
        $stmt->execute([
            'endpoint_id' => $endpointId,
            'http_method' => strtoupper($httpMethod),
            'api_database_id' => $apiDatabaseId,
            'requires_oauth' => $requiresOAuth ? 1 : 0,
            'required_scope' => $requiredScope,
            'default_headers_json' => $defaultHeadersJson,
            'routine_type' => $routineType,
            'is_active' => $isActive ? 1 : 0,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

    public function updateMethod(
        int $methodId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        ?string $requiredScope,
        ?string $defaultHeadersJson,
        string $routineType,
        bool $isActive,
    ): void {
        $stmt = $this->pdo()->prepare(
            'UPDATE api_endpoint_methods
             SET http_method = :http_method,
                 api_database_id = :api_database_id,
                 requires_oauth = :requires_oauth,
                 required_scope = :required_scope,
                 default_headers_json = :default_headers_json,
                 routine_type = :routine_type,
                 is_active = :is_active
             WHERE id = :id'
        );
        $stmt->execute([
            'http_method' => strtoupper($httpMethod),
            'api_database_id' => $apiDatabaseId,
            'requires_oauth' => $requiresOAuth ? 1 : 0,
            'required_scope' => $requiredScope,
            'default_headers_json' => $defaultHeadersJson,
            'routine_type' => $routineType,
            'is_active' => $isActive ? 1 : 0,
            'id' => $methodId,
        ]);
    }

    public function setMethodRoutineType(int $methodId, string $routineType): void
    {
        $stmt = $this->pdo()->prepare('UPDATE api_endpoint_methods SET routine_type = :routine_type WHERE id = :id');
        $stmt->execute(['routine_type' => $routineType, 'id' => $methodId]);
    }

    public function deleteMethod(int $methodId): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM api_endpoint_methods WHERE id = :id');
        $stmt->execute(['id' => $methodId]);
    }

    /**
     * @return list<ApiRoutine>
     */
    public function findRoutinesByMethodId(int $methodId): array
    {
        $stmt = $this->pdo()->prepare(
            'SELECT r.id, r.endpoint_method_id, r.version, r.source_code, r.script_path, r.is_active,
                    r.created_by, r.created_at, u.username AS created_by_username
             FROM api_routines r
             LEFT JOIN users u ON u.id = r.created_by
             WHERE r.endpoint_method_id = :method_id
             ORDER BY r.version DESC'
        );
        $stmt->execute(['method_id' => $methodId]);

        $list = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $list[] = ApiRoutine::fromRow($row);
            }
        }

        return $list;
    }

    public function findActiveRoutineByMethodId(int $methodId): ?ApiRoutine
    {
        $stmt = $this->pdo()->prepare(
            'SELECT r.id, r.endpoint_method_id, r.version, r.source_code, r.script_path, r.is_active,
                    r.created_by, r.created_at, u.username AS created_by_username
             FROM api_routines r
             LEFT JOIN users u ON u.id = r.created_by
             WHERE r.endpoint_method_id = :method_id AND r.is_active = 1
             ORDER BY r.version DESC
             LIMIT 1'
        );
        $stmt->execute(['method_id' => $methodId]);
        $row = $stmt->fetch();

        return is_array($row) ? ApiRoutine::fromRow($row) : null;
    }

    public function findRoutineById(int $routineId): ?ApiRoutine
    {
        $stmt = $this->pdo()->prepare(
            'SELECT r.id, r.endpoint_method_id, r.version, r.source_code, r.script_path, r.is_active,
                    r.created_by, r.created_at, u.username AS created_by_username
             FROM api_routines r
             LEFT JOIN users u ON u.id = r.created_by
             WHERE r.id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $routineId]);
        $row = $stmt->fetch();

        return is_array($row) ? ApiRoutine::fromRow($row) : null;
    }

    public function getNextRoutineVersion(int $methodId): int
    {
        $stmt = $this->pdo()->prepare(
            'SELECT COALESCE(MAX(version), 0) + 1 FROM api_routines WHERE endpoint_method_id = :method_id'
        );
        $stmt->execute(['method_id' => $methodId]);

        return max(1, (int) $stmt->fetchColumn());
    }

    public function createRoutineVersion(
        int $methodId,
        int $version,
        ?string $sourceCode,
        ?string $scriptPath,
        ?int $createdBy,
    ): int {
        $pdo = $this->pdo();
        $pdo->beginTransaction();

        try {
            $deactivate = $pdo->prepare(
                'UPDATE api_routines SET is_active = 0 WHERE endpoint_method_id = :method_id AND is_active = 1'
            );
            $deactivate->execute(['method_id' => $methodId]);

            $insert = $pdo->prepare(
                'INSERT INTO api_routines (endpoint_method_id, version, source_code, script_path, is_active, created_by)
                 VALUES (:method_id, :version, :source_code, :script_path, 1, :created_by)'
            );
            $insert->execute([
                'method_id' => $methodId,
                'version' => $version,
                'source_code' => $sourceCode,
                'script_path' => $scriptPath,
                'created_by' => $createdBy,
            ]);

            $newId = (int) $pdo->lastInsertId();
            $pdo->commit();

            return $newId;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }
    }

    public function activateRoutineVersion(int $methodId, int $routineId): bool
    {
        $pdo = $this->pdo();
        $pdo->beginTransaction();

        try {
            $check = $pdo->prepare(
                'SELECT id FROM api_routines WHERE id = :id AND endpoint_method_id = :method_id LIMIT 1'
            );
            $check->execute(['id' => $routineId, 'method_id' => $methodId]);
            if ($check->fetchColumn() === false) {
                $pdo->rollBack();
                return false;
            }

            $deactivate = $pdo->prepare('UPDATE api_routines SET is_active = 0 WHERE endpoint_method_id = :method_id');
            $deactivate->execute(['method_id' => $methodId]);

            $activate = $pdo->prepare('UPDATE api_routines SET is_active = 1 WHERE id = :id');
            $activate->execute(['id' => $routineId]);

            $pdo->commit();

            return true;
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }
    }

    public function recordApiRequestLog(
        ?int $endpointId,
        string $path,
        string $httpMethod,
        string $ipAddress,
        int $httpStatus,
        int $durationMs,
        ?int $oauthClientId,
    ): void {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO api_request_logs
                (endpoint_id, path, http_method, ip_address, http_status, duration_ms, oauth_client_id)
             VALUES
                (:endpoint_id, :path, :http_method, :ip_address, :http_status, :duration_ms, :oauth_client_id)'
        );
        $stmt->execute([
            'endpoint_id' => $endpointId,
            'path' => substr($path, 0, 255),
            'http_method' => substr(strtoupper($httpMethod), 0, 10),
            'ip_address' => substr($ipAddress, 0, 45),
            'http_status' => $httpStatus,
            'duration_ms' => max(0, $durationMs),
            'oauth_client_id' => $oauthClientId,
        ]);
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
