<?php

declare(strict_types=1);

namespace App\Models;

interface EndpointStoreInterface
{
    /**
     * @return list<ApiEndpoint>
     */
    public function findAllEndpoints(): array;

    /**
     * @return list<ApiEndpoint>
     */
    public function findAllActiveEndpoints(): array;

    public function findEndpointById(int $id): ?ApiEndpoint;

    public function existsEndpointByPath(string $path, ?int $excludeId = null): bool;

    public function createEndpoint(string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): int;

    public function updateEndpoint(int $id, string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): void;

    public function setEndpointActive(int $id, bool $isActive): void;

    public function deleteEndpoint(int $id): void;

    /**
     * @return list<ApiEndpointMethod>
     */
    public function findMethodsByEndpointId(int $endpointId): array;

    /**
     * Carrega todos os verbos ativos de endpoints ativos em uma única consulta (evita N+1 na documentação).
     *
     * @return list<ApiEndpointMethod>
     */
    public function findAllActiveMethods(): array;

    public function findMethodById(int $methodId): ?ApiEndpointMethod;

    public function existsMethod(int $endpointId, string $httpMethod, ?int $excludeMethodId = null): bool;

    public function createMethod(
        int $endpointId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        ?string $requiredScope,
        ?string $defaultHeadersJson,
        string $routineType,
        bool $isActive,
    ): int;

    public function updateMethod(
        int $methodId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        ?string $requiredScope,
        ?string $defaultHeadersJson,
        string $routineType,
        bool $isActive,
    ): void;

    public function setMethodRoutineType(int $methodId, string $routineType): void;

    public function deleteMethod(int $methodId): void;

    /**
     * @return list<ApiRoutine>
     */
    public function findRoutinesByMethodId(int $methodId): array;

    public function findActiveRoutineByMethodId(int $methodId): ?ApiRoutine;

    public function findRoutineById(int $routineId): ?ApiRoutine;

    public function getNextRoutineVersion(int $methodId): int;

    public function createRoutineVersion(
        int $methodId,
        int $version,
        ?string $sourceCode,
        ?string $scriptPath,
        ?int $createdBy,
    ): int;

    public function activateRoutineVersion(int $methodId, int $routineId): bool;

    public function recordApiRequestLog(
        ?int $endpointId,
        string $path,
        string $httpMethod,
        string $ipAddress,
        int $httpStatus,
        int $durationMs,
        ?int $oauthClientId,
    ): void;
}
