<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Core\Request;
use App\Models\ApiDatabaseStoreInterface;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use App\Models\AuditRecorderInterface;
use App\Models\EndpointStoreInterface;
use App\Models\OAuthClient;
use App\Models\User;
use PDOException;
use Throwable;

final readonly class EndpointService
{
    public const string DEFAULT_ROUTINE_TEMPLATE = "<?php\n\ndeclare(strict_types=1);\n\n// Variáveis disponíveis: \$request, \$response, \$params, \$db, \$auth\nreturn \$response->json([\n    'status' => 'ok',\n    'params' => \$params,\n], 200);\n";

    /** @var list<string> */
    private const array RESERVED_API_PATHS = ['/api/health'];

    /** @var list<string> */
    private const array FORBIDDEN_DEFAULT_HEADERS = [
        'set-cookie',
        'content-length',
        'transfer-encoding',
        'host',
        'connection',
    ];

    public function __construct(
        private EndpointStoreInterface $store,
        private ApiDatabaseStoreInterface $databaseStore,
        private PhpRoutineValidator $validator,
        private UploadService $uploadService,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
    ) {
    }

    /**
     * @return list<ApiEndpoint>
     */
    public function listEndpoints(): array
    {
        return $this->store->findAllEndpoints();
    }

    public function findEndpointById(int $id): ?ApiEndpoint
    {
        return $id > 0 ? $this->store->findEndpointById($id) : null;
    }

    /**
     * @return list<ApiEndpointMethod>
     */
    public function listMethods(int $endpointId): array
    {
        return $this->store->findMethodsByEndpointId($endpointId);
    }

    public function findMethodById(int $methodId): ?ApiEndpointMethod
    {
        return $methodId > 0 ? $this->store->findMethodById($methodId) : null;
    }

    /**
     * @return list<ApiRoutine>
     */
    public function listRoutines(int $methodId): array
    {
        return $this->store->findRoutinesByMethodId($methodId);
    }

    public function findActiveRoutine(int $methodId): ?ApiRoutine
    {
        return $this->store->findActiveRoutineByMethodId($methodId);
    }

    /**
     * @return array{success: bool, errors: list<string>, endpointId: ?int}
     */
    public function createEndpoint(
        User $actor,
        string $rawPath,
        string $description,
        ?int $apiDatabaseId,
        bool $isActive,
        string $clientIp,
    ): array {
        $validation = $this->validateEndpointInput($rawPath, $description, $apiDatabaseId, excludeId: null);
        if ($validation['errors'] !== []) {
            return ['success' => false, 'errors' => $validation['errors'], 'endpointId' => null];
        }

        try {
            $id = $this->store->createEndpoint(
                path: $validation['path'],
                description: $validation['description'],
                apiDatabaseId: $apiDatabaseId,
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return ['success' => false, 'errors' => ['Já existe um endpoint cadastrado com este caminho.'], 'endpointId' => null];
            }
            throw $e;
        }

        $this->safeAudit($actor->id, 'endpoint.created', 'api_endpoint', (string) $id, [
            'path' => $validation['path'],
            'api_database_id' => $apiDatabaseId,
        ], $clientIp);

        return ['success' => true, 'errors' => [], 'endpointId' => $id];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function updateEndpoint(
        User $actor,
        int $id,
        string $rawPath,
        string $description,
        ?int $apiDatabaseId,
        bool $isActive,
        string $clientIp,
    ): array {
        $existing = $this->store->findEndpointById($id);
        if ($existing === null) {
            return ['success' => false, 'errors' => ['Endpoint não encontrado.']];
        }

        $validation = $this->validateEndpointInput($rawPath, $description, $apiDatabaseId, excludeId: $id);
        if ($validation['errors'] !== []) {
            return ['success' => false, 'errors' => $validation['errors']];
        }

        try {
            $this->store->updateEndpoint(
                id: $existing->id,
                path: $validation['path'],
                description: $validation['description'],
                apiDatabaseId: $apiDatabaseId,
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return ['success' => false, 'errors' => ['Já existe outro endpoint cadastrado com este caminho.']];
            }
            throw $e;
        }

        $this->safeAudit($actor->id, 'endpoint.updated', 'api_endpoint', (string) $existing->id, [
            'path' => $validation['path'],
            'api_database_id' => $apiDatabaseId,
            'is_active' => $isActive,
        ], $clientIp);

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, error: ?string, newStatus: ?bool}
     */
    public function toggleEndpointStatus(User $actor, int $id, string $clientIp): array
    {
        $existing = $this->store->findEndpointById($id);
        if ($existing === null) {
            return ['success' => false, 'error' => 'Endpoint não encontrado.', 'newStatus' => null];
        }

        $newStatus = !$existing->isActive;
        $this->store->setEndpointActive($existing->id, $newStatus);

        $this->safeAudit($actor->id, $newStatus ? 'endpoint.activated' : 'endpoint.deactivated', 'api_endpoint', (string) $existing->id, [
            'path' => $existing->path,
        ], $clientIp);

        return ['success' => true, 'error' => null, 'newStatus' => $newStatus];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function deleteEndpoint(User $actor, int $id, string $clientIp): array
    {
        $existing = $this->store->findEndpointById($id);
        if ($existing === null) {
            return ['success' => false, 'error' => 'Endpoint não encontrado.'];
        }

        $this->store->deleteEndpoint($existing->id);

        $this->safeAudit($actor->id, 'endpoint.deleted', 'api_endpoint', (string) $existing->id, [
            'path' => $existing->path,
        ], $clientIp);

        return ['success' => true, 'error' => null];
    }

    /**
     * @return array{success: bool, errors: list<string>, methodId: ?int}
     */
    public function createMethod(
        User $actor,
        int $endpointId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        string $requiredScope,
        string $defaultHeadersRaw,
        string $routineType,
        bool $isActive,
        string $clientIp,
    ): array {
        $endpoint = $this->store->findEndpointById($endpointId);
        if ($endpoint === null) {
            return ['success' => false, 'errors' => ['Endpoint não encontrado.'], 'methodId' => null];
        }

        $validation = $this->validateMethodInput(
            $endpointId,
            $httpMethod,
            $apiDatabaseId,
            $requiresOAuth,
            $requiredScope,
            $defaultHeadersRaw,
            $routineType,
            excludeMethodId: null
        );

        if ($validation['errors'] !== []) {
            return ['success' => false, 'errors' => $validation['errors'], 'methodId' => null];
        }

        try {
            $methodId = $this->store->createMethod(
                endpointId: $endpoint->id,
                httpMethod: $validation['httpMethod'],
                apiDatabaseId: $apiDatabaseId,
                requiresOAuth: $requiresOAuth,
                requiredScope: $validation['requiredScope'],
                defaultHeadersJson: $validation['defaultHeadersJson'],
                routineType: $validation['routineType'],
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return ['success' => false, 'errors' => ['Este verbo HTTP já está cadastrado para o endpoint.'], 'methodId' => null];
            }
            throw $e;
        }

        $this->safeAudit($actor->id, 'endpoint_method.created', 'api_endpoint_method', (string) $methodId, [
            'endpoint_path' => $endpoint->path,
            'http_method' => $validation['httpMethod'],
            'requires_oauth' => $requiresOAuth,
        ], $clientIp);

        return ['success' => true, 'errors' => [], 'methodId' => $methodId];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function updateMethod(
        User $actor,
        int $endpointId,
        int $methodId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        string $requiredScope,
        string $defaultHeadersRaw,
        string $routineType,
        bool $isActive,
        string $clientIp,
    ): array {
        $method = $this->store->findMethodById($methodId);
        if ($method === null || $method->endpointId !== $endpointId) {
            return ['success' => false, 'errors' => ['Verbo HTTP não encontrado para este endpoint.']];
        }

        $validation = $this->validateMethodInput(
            $endpointId,
            $httpMethod,
            $apiDatabaseId,
            $requiresOAuth,
            $requiredScope,
            $defaultHeadersRaw,
            $routineType,
            excludeMethodId: $methodId
        );

        if ($validation['errors'] !== []) {
            return ['success' => false, 'errors' => $validation['errors']];
        }

        $this->store->updateMethod(
            methodId: $method->id,
            httpMethod: $validation['httpMethod'],
            apiDatabaseId: $apiDatabaseId,
            requiresOAuth: $requiresOAuth,
            requiredScope: $validation['requiredScope'],
            defaultHeadersJson: $validation['defaultHeadersJson'],
            routineType: $validation['routineType'],
            isActive: $isActive,
        );

        $this->safeAudit($actor->id, 'endpoint_method.updated', 'api_endpoint_method', (string) $method->id, [
            'http_method' => $validation['httpMethod'],
            'requires_oauth' => $requiresOAuth,
            'is_active' => $isActive,
        ], $clientIp);

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function deleteMethod(User $actor, int $endpointId, int $methodId, string $clientIp): array
    {
        $method = $this->store->findMethodById($methodId);
        if ($method === null || $method->endpointId !== $endpointId) {
            return ['success' => false, 'error' => 'Verbo HTTP não encontrado para este endpoint.'];
        }

        $this->store->deleteMethod($method->id);

        $this->safeAudit($actor->id, 'endpoint_method.deleted', 'api_endpoint_method', (string) $method->id, [
            'endpoint_id' => $endpointId,
            'http_method' => $method->httpMethod,
        ], $clientIp);

        return ['success' => true, 'error' => null];
    }

    /**
     * @return array{success: bool, errors: list<string>, version: ?int}
     */
    public function saveInlineRoutine(
        User $actor,
        int $endpointId,
        int $methodId,
        string $sourceCode,
        string $clientIp,
    ): array {
        $method = $this->store->findMethodById($methodId);
        if ($method === null || $method->endpointId !== $endpointId) {
            return ['success' => false, 'errors' => ['Verbo HTTP não encontrado.'], 'version' => null];
        }

        $validation = $this->validator->validate($sourceCode);
        if (!$validation['valid']) {
            return ['success' => false, 'errors' => $validation['errors'], 'version' => null];
        }

        $version = $this->store->getNextRoutineVersion($method->id);
        $scriptPath = $this->uploadService->writeManagedInlineScript($method->id, $version, $sourceCode);
        if ($scriptPath === null) {
            return [
                'success' => false,
                'errors' => ['Falha ao gravar o arquivo da rotina em storage/scripts/. Verifique permissões.'],
                'version' => null,
            ];
        }

        $routineId = $this->store->createRoutineVersion(
            methodId: $method->id,
            version: $version,
            sourceCode: $sourceCode,
            scriptPath: $scriptPath,
            createdBy: $actor->id,
        );
        $this->store->setMethodRoutineType($method->id, 'inline_code');

        $this->safeAudit($actor->id, 'routine.inline_saved', 'api_routine', (string) $routineId, [
            'endpoint_id' => $endpointId,
            'method_id' => $method->id,
            'http_method' => $method->httpMethod,
            'version' => $version,
        ], $clientIp);

        return ['success' => true, 'errors' => [], 'version' => $version];
    }

    /**
     * @param array<string, mixed> $fileEntry
     * @return array{success: bool, errors: list<string>, version: ?int}
     */
    public function saveUploadedRoutine(
        User $actor,
        int $endpointId,
        int $methodId,
        array $fileEntry,
        string $clientIp,
    ): array {
        $method = $this->store->findMethodById($methodId);
        if ($method === null || $method->endpointId !== $endpointId) {
            return ['success' => false, 'errors' => ['Verbo HTTP não encontrado.'], 'version' => null];
        }

        $version = $this->store->getNextRoutineVersion($method->id);
        $uploadResult = $this->uploadService->storeUploadedScript($fileEntry, $method->id, $version);
        if (!$uploadResult['success'] || $uploadResult['scriptPath'] === null) {
            return ['success' => false, 'errors' => $uploadResult['errors'], 'version' => null];
        }

        $routineId = $this->store->createRoutineVersion(
            methodId: $method->id,
            version: $version,
            sourceCode: $uploadResult['sourceCode'],
            scriptPath: $uploadResult['scriptPath'],
            createdBy: $actor->id,
        );
        $this->store->setMethodRoutineType($method->id, 'uploaded_script');

        $this->safeAudit($actor->id, 'routine.uploaded', 'api_routine', (string) $routineId, [
            'endpoint_id' => $endpointId,
            'method_id' => $method->id,
            'http_method' => $method->httpMethod,
            'version' => $version,
            'script_path' => $uploadResult['scriptPath'],
        ], $clientIp);

        return ['success' => true, 'errors' => [], 'version' => $version];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function activateRoutineVersion(
        User $actor,
        int $endpointId,
        int $methodId,
        int $routineId,
        string $clientIp,
    ): array {
        $method = $this->store->findMethodById($methodId);
        if ($method === null || $method->endpointId !== $endpointId) {
            return ['success' => false, 'error' => 'Verbo HTTP não encontrado.'];
        }

        $routine = $this->store->findRoutineById($routineId);
        if ($routine === null || $routine->endpointMethodId !== $method->id) {
            return ['success' => false, 'error' => 'Versão de rotina não encontrada.'];
        }

        if (!$this->store->activateRoutineVersion($method->id, $routine->id)) {
            return ['success' => false, 'error' => 'Não foi possível ativar esta versão de rotina.'];
        }

        $type = ($routine->scriptPath !== null && str_starts_with($routine->scriptPath, 'upload_'))
            ? 'uploaded_script'
            : 'inline_code';
        $this->store->setMethodRoutineType($method->id, $type);

        $this->safeAudit($actor->id, 'routine.version_activated', 'api_routine', (string) $routine->id, [
            'method_id' => $method->id,
            'version' => $routine->version,
        ], $clientIp);

        return ['success' => true, 'error' => null];
    }

    /**
     * @return array{errors: list<string>, path: string, description: ?string}
     */
    private function validateEndpointInput(
        string $rawPath,
        string $description,
        ?int $apiDatabaseId,
        ?int $excludeId,
    ): array {
        $errors = [];
        $normalizedPath = Request::normalizePath(trim($rawPath));

        if (!str_starts_with($normalizedPath, '/api/') || strlen($normalizedPath) <= 5) {
            $errors[] = 'O caminho do endpoint deve iniciar obrigatoriamente com "/api/" (ex.: /api/v1/clients/{id}).';
        } elseif (strlen($normalizedPath) > 255) {
            $errors[] = 'O caminho do endpoint deve ter no máximo 255 caracteres.';
        } elseif (in_array(strtolower($normalizedPath), self::RESERVED_API_PATHS, true)) {
            $errors[] = sprintf('O caminho "%s" é reservado pelo sistema.', $normalizedPath);
        } else {
            $segments = explode('/', ltrim($normalizedPath, '/'));
            $seenParams = [];
            foreach ($segments as $segment) {
                if (preg_match('/^\{([a-zA-Z_][a-zA-Z0-9_]*)\}$/', $segment, $m) === 1) {
                    if (in_array($m[1], $seenParams, true)) {
                        $errors[] = sprintf('Parâmetro dinâmico duplicado na rota: "{%s}".', $m[1]);
                        break;
                    }
                    $seenParams[] = $m[1];
                } elseif (preg_match('/^[a-zA-Z0-9._-]+$/', $segment) !== 1) {
                    $errors[] = sprintf('Segmento inválido na rota: "%s".', $segment);
                    break;
                }
            }

            if ($errors === [] && $this->store->existsEndpointByPath($normalizedPath, $excludeId)) {
                $errors[] = 'Já existe um endpoint cadastrado com este caminho normalizado.';
            } elseif ($errors === [] && str_contains($normalizedPath, '{')) {
                $candidateSkeleton = $this->canonicalRouteSkeleton($normalizedPath);
                foreach ($this->store->findAllEndpoints() as $existingEndpoint) {
                    if ($excludeId !== null && $existingEndpoint->id === $excludeId) {
                        continue;
                    }
                    if (
                        str_contains($existingEndpoint->path, '{')
                        && $this->canonicalRouteSkeleton($existingEndpoint->path) === $candidateSkeleton
                    ) {
                        $errors[] = sprintf(
                            'Conflito estrutural de rota dinâmica com o endpoint já existente "%s".',
                            $existingEndpoint->path
                        );
                        break;
                    }
                }
            }
        }

        $trimmedDesc = trim($description);
        if (mb_strlen($trimmedDesc, 'UTF-8') > 500) {
            $errors[] = 'A descrição deve ter no máximo 500 caracteres.';
        }

        if ($apiDatabaseId !== null && $this->databaseStore->findById($apiDatabaseId) === null) {
            $errors[] = 'O banco de dados selecionado não existe.';
        }

        return [
            'errors' => $errors,
            'path' => $normalizedPath,
            'description' => $trimmedDesc !== '' ? $trimmedDesc : null,
        ];
    }

    /**
     * @return array{
     *     errors: list<string>,
     *     httpMethod: string,
     *     requiredScope: ?string,
     *     defaultHeadersJson: ?string,
     *     routineType: string
     * }
     */
    private function validateMethodInput(
        int $endpointId,
        string $httpMethod,
        ?int $apiDatabaseId,
        bool $requiresOAuth,
        string $requiredScope,
        string $defaultHeadersRaw,
        string $routineType,
        ?int $excludeMethodId,
    ): array {
        $errors = [];
        $normalizedMethod = strtoupper(trim($httpMethod));

        if (!in_array($normalizedMethod, ApiEndpointMethod::ALLOWED_HTTP_METHODS, true)) {
            $errors[] = 'Verbo HTTP inválido.';
        } elseif ($this->store->existsMethod($endpointId, $normalizedMethod, $excludeMethodId)) {
            $errors[] = sprintf('O verbo %s já está configurado neste endpoint.', $normalizedMethod);
        }

        if ($apiDatabaseId !== null && $this->databaseStore->findById($apiDatabaseId) === null) {
            $errors[] = 'O banco de dados selecionado para este verbo não existe.';
        }

        $normalizedScope = null;
        if ($requiresOAuth && trim($requiredScope) !== '') {
            $scopes = OAuthClient::splitTokens($requiredScope);
            foreach ($scopes as $scope) {
                if (preg_match('/^[a-zA-Z0-9._:-]{1,48}$/', $scope) !== 1) {
                    $errors[] = sprintf('Escopo inválido: "%s".', $scope);
                    break;
                }
            }
            $normalizedScope = implode(' ', $scopes);
            if (strlen($normalizedScope) > 120) {
                $errors[] = 'O campo de escopo exigido excede 120 caracteres.';
            }
        }

        $headersJson = null;
        $trimmedHeaders = trim($defaultHeadersRaw);
        if ($trimmedHeaders !== '') {
            $decoded = json_decode($trimmedHeaders, true);
            if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
                $errors[] = 'Cabeçalhos padrão devem ser um objeto JSON válido (ex.: {"X-API-Version": "1.0"}).';
            } else {
                $cleanHeaders = [];
                foreach ($decoded as $k => $v) {
                    if (!is_string($k) || !is_scalar($v) || preg_match('/^[a-zA-Z0-9-]+$/', trim($k)) !== 1) {
                        $errors[] = 'Cada cabeçalho padrão deve ter nome HTTP válido e valor escalar.';
                        break;
                    }
                    $headerName = trim($k);
                    if (in_array(strtolower($headerName), self::FORBIDDEN_DEFAULT_HEADERS, true)) {
                        $errors[] = sprintf('O cabeçalho "%s" não é permitido em cabeçalhos padrão.', $headerName);
                        break;
                    }
                    $cleanHeaders[$headerName] = str_replace(["\r", "\n"], '', (string) $v);
                }
                if ($errors === [] && $cleanHeaders !== []) {
                    $encoded = json_encode($cleanHeaders, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                    $headersJson = $encoded !== false ? $encoded : null;
                }
            }
        }

        $normalizedRoutineType = in_array($routineType, ApiEndpointMethod::ALLOWED_ROUTINE_TYPES, true)
            ? $routineType
            : 'inline_code';

        return [
            'errors' => $errors,
            'httpMethod' => $normalizedMethod,
            'requiredScope' => $normalizedScope,
            'defaultHeadersJson' => $headersJson,
            'routineType' => $normalizedRoutineType,
        ];
    }

    private function canonicalRouteSkeleton(string $normalizedPath): string
    {
        return preg_replace('/\{[a-zA-Z_][a-zA-Z0-9_]*\}/', '{}', $normalizedPath) ?? $normalizedPath;
    }

    /**
     * @param array<string, mixed> $details
     */
    private function safeAudit(
        int $userId,
        string $action,
        string $entityType,
        ?string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        try {
            $this->auditLog->record($userId, $action, $entityType, $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria de endpoints', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
