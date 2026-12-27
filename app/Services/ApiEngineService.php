<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\EndpointStoreInterface;
use RuntimeException;
use Throwable;

final readonly class ApiEngineService
{
    public function __construct(
        private EndpointStoreInterface $store,
        private EndpointExecutor $executor,
        private OAuth2Service $oauthService,
        private DatabaseConnectionService $databaseConnectionService,
        private Logger $logger,
        private string $corsAllowedOrigins = '*',
        private string $corsAllowedMethods = 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        private string $corsAllowedHeaders = 'Authorization, Content-Type, Accept',
    ) {
    }

    public function handle(Request $request): Response
    {
        $startNs = hrtime(true);
        $path = $request->path;
        $httpMethod = $request->method;

        $matched = $this->matchEndpoint($path);
        if ($matched === null) {
            $response = $this->applyCorsHeaders(
                Response::errorJson('not_found', 'Endpoint não encontrado ou inativo.', 404)
            );
            $this->safeLogRequest(null, $path, $httpMethod, $request->clientIp, $response->statusCode(), $startNs, null);

            return $response;
        }

        /** @var ApiEndpoint $endpoint */
        $endpoint = $matched['endpoint'];
        /** @var array<string, string> $params */
        $params = $matched['params'];

        $allMethods = $this->store->findMethodsByEndpointId($endpoint->id);
        $activeMethods = [];
        foreach ($allMethods as $m) {
            if ($m->isActive) {
                $activeMethods[$m->httpMethod] = $m;
            }
        }

        // Preflight CORS automático para OPTIONS quando não houver rotina customizada para OPTIONS
        if ($httpMethod === 'OPTIONS' && !isset($activeMethods['OPTIONS'])) {
            $allowList = array_keys($activeMethods);
            $allowList[] = 'OPTIONS';
            $allowList = array_values(array_unique($allowList));
            sort($allowList);

            $response = $this->applyCorsHeaders(
                Response::noContent(['Allow' => implode(', ', $allowList)])
            );
            $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, 204, $startNs, null);

            return $response;
        }

        if (!isset($activeMethods[$httpMethod])) {
            $allowList = array_keys($activeMethods);
            if ($allowList !== []) {
                $allowList[] = 'OPTIONS';
                $allowList = array_values(array_unique($allowList));
                sort($allowList);
                $allowHeader = implode(', ', $allowList);

                $response = $this->applyCorsHeaders(
                    Response::errorJson(
                        errorCode: 'method_not_allowed',
                        message: 'Método HTTP não permitido para este endpoint.',
                        status: 405,
                        headers: ['Allow' => $allowHeader],
                    )
                );
            } else {
                $response = $this->applyCorsHeaders(
                    Response::errorJson('not_found', 'Nenhum verbo HTTP ativo configurado para este endpoint.', 404)
                );
            }

            $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, $response->statusCode(), $startNs, null);

            return $response;
        }

        /** @var ApiEndpointMethod $methodConfig */
        $methodConfig = $activeMethods[$httpMethod];

        // Autenticação OAuth2 obrigatória quando configurada no verbo HTTP
        $authContext = null;
        $oauthClientId = null;

        if ($methodConfig->requiresOAuth) {
            $authCheck = $this->oauthService->validateBearerToken(
                plainToken: $request->bearerToken(),
                requiredScope: $methodConfig->requiredScope,
            );

            if (!$authCheck['valid']) {
                $headers = [];
                if ($authCheck['status'] === 401) {
                    $headers['WWW-Authenticate'] = 'Bearer realm="API"';
                } elseif ($authCheck['status'] === 403 && $methodConfig->requiredScope !== null) {
                    $headers['WWW-Authenticate'] = sprintf(
                        'Bearer error="insufficient_scope", scope="%s"',
                        str_replace('"', '', $methodConfig->requiredScope)
                    );
                }

                $response = $this->applyCorsHeaders(
                    Response::errorJson(
                        errorCode: $authCheck['error'] ?? 'unauthorized',
                        message: $authCheck['message'] ?? 'Acesso não autorizado.',
                        status: $authCheck['status'],
                        headers: $headers,
                    )
                );
                $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, $response->statusCode(), $startNs, null);

                return $response;
            }

            $authContext = $authCheck['auth'];
            $oauthClientId = $authContext !== null ? (int) $authContext['oauth_client_id'] : null;
        }

        // Resolução do banco de dados da API (sobrescrita do método ?? padrão do endpoint ?? null)
        $resolvedDatabaseId = $methodConfig->apiDatabaseId ?? $endpoint->apiDatabaseId;
        $apiPdo = null;

        if ($resolvedDatabaseId !== null) {
            try {
                $apiPdo = $this->databaseConnectionService->openActiveConnection($resolvedDatabaseId);
            } catch (RuntimeException $e) {
                $response = $this->applyCorsHeaders(
                    Response::errorJson(
                        errorCode: 'service_unavailable',
                        message: 'O banco de dados vinculado a este endpoint está indisponível ou desativado.',
                        status: 503,
                    )
                );
                $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, 503, $startNs, $oauthClientId);

                return $response;
            }
        }

        // Busca rotina ativa
        $routine = $this->store->findActiveRoutineByMethodId($methodConfig->id);
        if ($routine === null) {
            $response = $this->applyCorsHeaders(
                Response::errorJson(
                    errorCode: 'routine_not_configured',
                    message: 'Nenhuma rotina PHP ativa está vinculada a este endpoint e verbo HTTP.',
                    status: 501,
                )
            );
            $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, 501, $startNs, $oauthClientId);

            return $response;
        }

        $response = $this->executor->execute(
            method: $methodConfig,
            routine: $routine,
            request: $request,
            params: $params,
            db: $apiPdo,
            auth: $authContext,
        );

        // Aplica cabeçalhos padrão configurados no método sem sobrescrever headers explícitos da rotina
        foreach ($methodConfig->parsedDefaultHeaders() as $headerName => $headerValue) {
            if ($response->header($headerName) === null) {
                $response = $response->withHeader($headerName, $headerValue);
            }
        }

        $response = $this->applyCorsHeaders($response);
        $this->safeLogRequest($endpoint->id, $path, $httpMethod, $request->clientIp, $response->statusCode(), $startNs, $oauthClientId);

        return $response;
    }

    /**
     * Resolve o endpoint ativo com precedência absoluta de rotas estáticas sobre rotas dinâmicas.
     *
     * @return ?array{endpoint: ApiEndpoint, params: array<string, string>}
     */
    private function matchEndpoint(string $normalizedPath): ?array
    {
        $activeEndpoints = $this->store->findAllActiveEndpoints();
        $dynamicCandidates = [];

        // 1. Rotas estáticas primeiro
        foreach ($activeEndpoints as $endpoint) {
            if (!str_contains($endpoint->path, '{')) {
                if ($endpoint->path === $normalizedPath) {
                    return ['endpoint' => $endpoint, 'params' => []];
                }
            } else {
                $dynamicCandidates[] = $endpoint;
            }
        }

        // 2. Rotas dinâmicas com parâmetros {param}
        foreach ($dynamicCandidates as $endpoint) {
            $params = $this->matchDynamicPattern($endpoint->path, $normalizedPath);
            if ($params !== null) {
                return ['endpoint' => $endpoint, 'params' => $params];
            }
        }

        return null;
    }

    /**
     * @return ?array<string, string>
     */
    private function matchDynamicPattern(string $routePath, string $requestPath): ?array
    {
        $segments = explode('/', $routePath);
        $paramNames = [];
        $regexSegments = [];

        foreach ($segments as $segment) {
            if (preg_match('/^\{([a-zA-Z_][a-zA-Z0-9_]*)\}$/', $segment, $matches) === 1) {
                $paramNames[] = $matches[1];
                $regexSegments[] = '([^/]+)';
            } else {
                $regexSegments[] = preg_quote($segment, '#');
            }
        }

        $pattern = '#^' . implode('/', $regexSegments) . '$#';
        if (preg_match($pattern, $requestPath, $found) !== 1) {
            return null;
        }

        $params = [];
        foreach ($paramNames as $index => $name) {
            $params[$name] = rawurldecode((string) ($found[$index + 1] ?? ''));
        }

        return $params;
    }

    public function applyCorsHeaders(Response $response): Response
    {
        $headers = [];
        if ($this->corsAllowedOrigins !== '') {
            $headers['Access-Control-Allow-Origin'] = $this->corsAllowedOrigins;
            if ($this->corsAllowedOrigins !== '*') {
                $headers['Vary'] = 'Origin';
            }
        }
        if ($this->corsAllowedMethods !== '') {
            $headers['Access-Control-Allow-Methods'] = $this->corsAllowedMethods;
        }
        if ($this->corsAllowedHeaders !== '') {
            $headers['Access-Control-Allow-Headers'] = $this->corsAllowedHeaders;
        }

        return $headers !== [] ? $response->withHeaders($headers) : $response;
    }

    private function safeLogRequest(
        ?int $endpointId,
        string $path,
        string $httpMethod,
        string $ipAddress,
        int $httpStatus,
        int $startNs,
        ?int $oauthClientId,
    ): void {
        try {
            $durationMs = (int) round((hrtime(true) - $startNs) / 1_000_000);
            $this->store->recordApiRequestLog(
                endpointId: $endpointId,
                path: $path,
                httpMethod: $httpMethod,
                ipAddress: $ipAddress,
                httpStatus: $httpStatus,
                durationMs: $durationMs,
                oauthClientId: $oauthClientId,
            );
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar api_request_logs', [
                'path' => $path,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
