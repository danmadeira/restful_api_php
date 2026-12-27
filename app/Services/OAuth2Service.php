<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Models\AuditRecorderInterface;
use App\Models\OAuthAccessToken;
use App\Models\OAuthClient;
use App\Models\OAuthStoreInterface;
use App\Models\User;
use Throwable;

final readonly class OAuth2Service
{
    public const int DEFAULT_TOKEN_TTL_SECONDS = 3600;

    /** @var list<string> */
    public const array SUPPORTED_GRANT_TYPES = ['client_credentials'];

    private const string DUMMY_ARGON2ID_HASH = '$argon2id$v=19$m=65536,t=4,p=1$KpMLTWbEL1Ip4PJ6B4Nqdg$ZQuSCisewq/zA4742Wf2lBfM+8Fz0IroiJIj7dtfNRY';
    private const string DUMMY_BCRYPT_HASH = '$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG';

    public function __construct(
        private OAuthStoreInterface $store,
        private PasswordService $passwordService,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
        private int $tokenTtlSeconds = self::DEFAULT_TOKEN_TTL_SECONDS,
    ) {
    }

    /**
     * @return list<OAuthClient>
     */
    public function listClients(): array
    {
        return $this->store->findAllClientsWithTokenCount();
    }

    /**
     * @return list<OAuthAccessToken>
     */
    public function listRecentTokens(int $limit = 50): array
    {
        return $this->store->findRecentTokens($limit);
    }

    public function findClientById(int $id): ?OAuthClient
    {
        if ($id <= 0) {
            return null;
        }

        return $this->store->findClientById($id);
    }

    /**
     * @return array{
     *     success: bool,
     *     errors: list<string>,
     *     id: ?int,
     *     clientId: ?string,
     *     plainSecret: ?string
     * }
     */
    public function createClient(
        User $actor,
        string $name,
        string $rawScopes,
        string $rawGrantTypes,
        string $redirectUri,
        bool $isActive,
        string $clientIp,
    ): array {
        $validation = $this->validateClientInput($name, $rawScopes, $rawGrantTypes, $redirectUri);
        if ($validation['errors'] !== []) {
            return [
                'success' => false,
                'errors' => $validation['errors'],
                'id' => null,
                'clientId' => null,
                'plainSecret' => null,
            ];
        }

        $clientId = 'cli_' . bin2hex(random_bytes(16));
        $plainSecret = 'sec_' . bin2hex(random_bytes(24));
        $secretHash = $this->passwordService->hash($plainSecret);

        $id = $this->store->createClient(
            clientId: $clientId,
            clientSecretHash: $secretHash,
            name: trim($name),
            scopes: $validation['scopes'],
            grantTypes: $validation['grantTypes'],
            redirectUri: $validation['redirectUri'],
            isActive: $isActive,
        );

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_client.created',
            entityId: (string) $id,
            details: [
                'name' => trim($name),
                'client_id' => $clientId,
                'scopes' => $validation['scopes'],
                'grant_types' => $validation['grantTypes'],
            ],
            ipAddress: $clientIp,
        );

        return [
            'success' => true,
            'errors' => [],
            'id' => $id,
            'clientId' => $clientId,
            'plainSecret' => $plainSecret,
        ];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function updateClient(
        User $actor,
        int $id,
        string $name,
        string $rawScopes,
        string $rawGrantTypes,
        string $redirectUri,
        bool $isActive,
        string $clientIp,
    ): array {
        $client = $this->store->findClientById($id);
        if ($client === null) {
            return ['success' => false, 'errors' => ['Conta OAuth2 não encontrada.']];
        }

        $validation = $this->validateClientInput($name, $rawScopes, $rawGrantTypes, $redirectUri);
        if ($validation['errors'] !== []) {
            return ['success' => false, 'errors' => $validation['errors']];
        }

        $this->store->updateClient(
            id: $client->id,
            name: trim($name),
            scopes: $validation['scopes'],
            grantTypes: $validation['grantTypes'],
            redirectUri: $validation['redirectUri'],
            isActive: $isActive,
        );

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_client.updated',
            entityId: (string) $client->id,
            details: [
                'name' => trim($name),
                'client_id' => $client->clientId,
                'scopes' => $validation['scopes'],
                'is_active' => $isActive,
            ],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, error: ?string, clientId: ?string, plainSecret: ?string}
     */
    public function regenerateSecret(User $actor, int $id, string $clientIp): array
    {
        $client = $this->store->findClientById($id);
        if ($client === null) {
            return [
                'success' => false,
                'error' => 'Conta OAuth2 não encontrada.',
                'clientId' => null,
                'plainSecret' => null,
            ];
        }

        $plainSecret = 'sec_' . bin2hex(random_bytes(24));
        $secretHash = $this->passwordService->hash($plainSecret);
        $this->store->updateClientSecretHash($client->id, $secretHash);

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_client.secret_regenerated',
            entityId: (string) $client->id,
            details: ['client_id' => $client->clientId],
            ipAddress: $clientIp,
        );

        return [
            'success' => true,
            'error' => null,
            'clientId' => $client->clientId,
            'plainSecret' => $plainSecret,
        ];
    }

    /**
     * @return array{success: bool, error: ?string, newStatus: ?bool}
     */
    public function toggleClientStatus(User $actor, int $id, string $clientIp): array
    {
        $client = $this->store->findClientById($id);
        if ($client === null) {
            return ['success' => false, 'error' => 'Conta OAuth2 não encontrada.', 'newStatus' => null];
        }

        $newStatus = !$client->isActive;
        $this->store->setClientActive($client->id, $newStatus);

        $this->safeAudit(
            userId: $actor->id,
            action: $newStatus ? 'oauth_client.activated' : 'oauth_client.deactivated',
            entityId: (string) $client->id,
            details: ['client_id' => $client->clientId, 'is_active' => $newStatus],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null, 'newStatus' => $newStatus];
    }

    /**
     * @return array{success: bool, error: ?string, revokedCount: int}
     */
    public function revokeClientTokens(User $actor, int $id, string $clientIp): array
    {
        $client = $this->store->findClientById($id);
        if ($client === null) {
            return ['success' => false, 'error' => 'Conta OAuth2 não encontrada.', 'revokedCount' => 0];
        }

        $count = $this->store->revokeAllTokensForClient($client->id);

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_client.tokens_revoked',
            entityId: (string) $client->id,
            details: ['client_id' => $client->clientId, 'revoked_count' => $count],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null, 'revokedCount' => $count];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function deleteClient(User $actor, int $id, string $clientIp): array
    {
        $client = $this->store->findClientById($id);
        if ($client === null) {
            return ['success' => false, 'error' => 'Conta OAuth2 não encontrada.'];
        }

        $this->store->deleteClient($client->id);

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_client.deleted',
            entityId: (string) $client->id,
            details: ['client_id' => $client->clientId, 'name' => $client->name],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null];
    }

    public function revokeToken(User $actor, int $tokenId, string $clientIp): bool
    {
        if ($tokenId <= 0) {
            return false;
        }

        $revoked = $this->store->revokeTokenById($tokenId);
        if ($revoked) {
            $this->safeAudit(
                userId: $actor->id,
                action: 'oauth_token.revoked',
                entityId: (string) $tokenId,
                details: [],
                ipAddress: $clientIp,
            );
        }

        return $revoked;
    }

    public function purgeExpiredTokens(User $actor, string $clientIp): int
    {
        $purged = $this->store->purgeExpiredAndRevokedTokens();

        $this->safeAudit(
            userId: $actor->id,
            action: 'oauth_token.purged',
            entityId: null,
            details: ['deleted_count' => $purged],
            ipAddress: $clientIp,
        );

        return $purged;
    }

    /**
     * Emite token OAuth2 via fluxo client_credentials (RFC 6749).
     */
    public function issueClientCredentialsToken(Request $request): Response
    {
        $noCacheHeaders = [
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ];

        $grantType = is_string($request->input('grant_type')) ? trim($request->input('grant_type')) : '';
        if ($grantType === '') {
            return Response::errorJson(
                errorCode: 'invalid_request',
                message: 'Parâmetro obrigatório "grant_type" ausente.',
                status: 400,
                headers: $noCacheHeaders,
            );
        }

        if ($grantType !== 'client_credentials') {
            return Response::errorJson(
                errorCode: 'unsupported_grant_type',
                message: 'Tipo de concessão não suportado. Utilize "client_credentials".',
                status: 400,
                headers: $noCacheHeaders,
            );
        }

        $credentials = $this->extractClientCredentials($request);
        if ($credentials['error'] !== null) {
            return Response::errorJson(
                errorCode: $credentials['error'],
                message: $credentials['message'] ?? 'Credenciais OAuth2 inválidas.',
                status: $credentials['status'],
                headers: array_merge($noCacheHeaders, $credentials['headers']),
            );
        }

        $clientId = $credentials['clientId'];
        $clientSecret = $credentials['clientSecret'];
        $usedBasicAuth = $credentials['usedBasicAuth'];

        $client = $this->store->findClientByClientId($clientId);
        $dummyHash = defined('PASSWORD_ARGON2ID') ? self::DUMMY_ARGON2ID_HASH : self::DUMMY_BCRYPT_HASH;
        $hashToVerify = $client !== null ? $client->clientSecretHash : $dummyHash;
        $secretMatches = $this->passwordService->verify($clientSecret, $hashToVerify);

        if (
            $client === null
            || !$client->isActive
            || !$secretMatches
            || !in_array('client_credentials', $client->grantTypeList(), true)
        ) {
            $this->logger->warning('Falha na autenticação OAuth2 client_credentials', [
                'client_id' => $clientId,
                'ip' => $request->clientIp,
            ]);

            $headers = $noCacheHeaders;
            if ($usedBasicAuth) {
                $headers['WWW-Authenticate'] = 'Basic realm="OAuth2"';
            }

            return Response::errorJson(
                errorCode: 'invalid_client',
                message: 'Credenciais de cliente OAuth2 inválidas ou conta inativa.',
                status: 401,
                headers: $headers,
            );
        }

        if ($this->passwordService->needsRehash($client->clientSecretHash)) {
            $this->store->updateClientSecretHash($client->id, $this->passwordService->hash($clientSecret));
        }

        $allowedScopes = $client->scopeList();
        $rawRequestedScope = is_string($request->input('scope')) ? trim($request->input('scope')) : '';

        if ($rawRequestedScope === '') {
            $grantedScopes = $allowedScopes;
        } else {
            $requestedScopes = OAuthClient::splitTokens($rawRequestedScope);
            foreach ($requestedScopes as $requested) {
                if (!in_array($requested, $allowedScopes, true)) {
                    return Response::errorJson(
                        errorCode: 'invalid_scope',
                        message: sprintf('Escopo "%s" não autorizado para esta conta OAuth2.', $requested),
                        status: 400,
                        headers: $noCacheHeaders,
                    );
                }
            }
            $grantedScopes = $requestedScopes;
        }

        $grantedScopeString = implode(' ', $grantedScopes);
        $ttl = max(60, $this->tokenTtlSeconds);
        $plainToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $plainToken);
        $expiresAtUtc = gmdate('Y-m-d H:i:s', time() + $ttl);

        $this->store->createAccessToken(
            tokenHash: $tokenHash,
            oauthClientId: $client->id,
            scopes: $grantedScopeString,
            expiresAtUtc: $expiresAtUtc,
        );

        return Response::json(
            data: [
                'access_token' => $plainToken,
                'token_type' => 'Bearer',
                'expires_in' => $ttl,
                'scope' => $grantedScopeString,
            ],
            status: 200,
            headers: $noCacheHeaders,
        );
    }

    /**
     * Valida um Bearer token opaco em tempo constante (hash_equals), verificando expiração,
     * revogação, status ativo do cliente OAuth2 e escopo exigido.
     *
     * @return array{
     *     valid: bool,
     *     status: int,
     *     error: ?string,
     *     message: ?string,
     *     auth: ?array{
     *         token_id: int,
     *         oauth_client_id: int,
     *         client_id: string,
     *         client_name: string,
     *         scopes: list<string>,
     *         expires_at: string
     *     }
     * }
     */
    public function validateBearerToken(?string $plainToken, ?string $requiredScope = null): array
    {
        if ($plainToken === null || trim($plainToken) === '' || strlen($plainToken) > 256) {
            return [
                'valid' => false,
                'status' => 401,
                'error' => 'unauthorized',
                'message' => 'Token de acesso ausente ou inválido.',
                'auth' => null,
            ];
        }

        $computedHash = hash('sha256', $plainToken);
        $token = $this->store->findAccessTokenByHash($computedHash);

        if (
            $token === null
            || !hash_equals($token->tokenHash, $computedHash)
            || !$token->isValid()
        ) {
            return [
                'valid' => false,
                'status' => 401,
                'error' => 'unauthorized',
                'message' => 'Token de acesso inválido, expirado, revogado ou de cliente inativo.',
                'auth' => null,
            ];
        }

        $effectiveScopes = $token->effectiveScopeList();
        if ($requiredScope !== null && trim($requiredScope) !== '') {
            $requiredList = OAuthClient::splitTokens($requiredScope);
            foreach ($requiredList as $needed) {
                if (!in_array($needed, $effectiveScopes, true)) {
                    return [
                        'valid' => false,
                        'status' => 403,
                        'error' => 'insufficient_scope',
                        'message' => 'Token válido, porém sem o escopo necessário para este recurso.',
                        'auth' => null,
                    ];
                }
            }
        }

        return [
            'valid' => true,
            'status' => 200,
            'error' => null,
            'message' => null,
            'auth' => [
                'token_id' => $token->id,
                'oauth_client_id' => $token->oauthClientId,
                'client_id' => $token->clientIdentifier,
                'client_name' => $token->clientName,
                'scopes' => $effectiveScopes,
                'expires_at' => $token->expiresAt,
            ],
        ];
    }

    /**
     * @return array{
     *     clientId: string,
     *     clientSecret: string,
     *     usedBasicAuth: bool,
     *     error: ?string,
     *     message: ?string,
     *     status: int,
     *     headers: array<string, string>
     * }
     */
    private function extractClientCredentials(Request $request): array
    {
        $authHeader = $request->header('authorization');
        $hasBasic = $authHeader !== null && preg_match('/^Basic\s+(.+)$/i', $authHeader, $basicMatches) === 1;

        $bodyClientId = is_string($request->input('client_id')) ? trim($request->input('client_id')) : '';
        $bodyClientSecret = is_string($request->input('client_secret')) ? $request->input('client_secret') : '';
        $hasBodyCreds = $bodyClientId !== '' || $bodyClientSecret !== '';

        if ($hasBasic && $hasBodyCreds) {
            return [
                'clientId' => '',
                'clientSecret' => '',
                'usedBasicAuth' => true,
                'error' => 'invalid_request',
                'message' => 'Envie as credenciais apenas via Authorization Basic ou apenas no corpo da requisição, nunca ambos.',
                'status' => 400,
                'headers' => [],
            ];
        }

        if ($hasBasic) {
            $decoded = base64_decode(trim($basicMatches[1]), true);
            if ($decoded === false || !str_contains($decoded, ':')) {
                return [
                    'clientId' => '',
                    'clientSecret' => '',
                    'usedBasicAuth' => true,
                    'error' => 'invalid_client',
                    'message' => 'Cabeçalho Authorization Basic malformado.',
                    'status' => 401,
                    'headers' => ['WWW-Authenticate' => 'Basic realm="OAuth2"'],
                ];
            }

            [$rawId, $rawSecret] = explode(':', $decoded, 2);
            $clientId = urldecode($rawId);
            $clientSecret = urldecode($rawSecret);

            if ($clientId === '' || $clientSecret === '') {
                return [
                    'clientId' => '',
                    'clientSecret' => '',
                    'usedBasicAuth' => true,
                    'error' => 'invalid_client',
                    'message' => 'client_id ou client_secret ausentes no cabeçalho Authorization Basic.',
                    'status' => 401,
                    'headers' => ['WWW-Authenticate' => 'Basic realm="OAuth2"'],
                ];
            }

            return [
                'clientId' => $clientId,
                'clientSecret' => $clientSecret,
                'usedBasicAuth' => true,
                'error' => null,
                'message' => null,
                'status' => 200,
                'headers' => [],
            ];
        }

        if ($bodyClientId === '' || $bodyClientSecret === '') {
            return [
                'clientId' => '',
                'clientSecret' => '',
                'usedBasicAuth' => false,
                'error' => 'invalid_client',
                'message' => 'Informe client_id e client_secret via Authorization Basic ou no corpo da requisição.',
                'status' => 401,
                'headers' => ['WWW-Authenticate' => 'Basic realm="OAuth2"'],
            ];
        }

        return [
            'clientId' => $bodyClientId,
            'clientSecret' => $bodyClientSecret,
            'usedBasicAuth' => false,
            'error' => null,
            'message' => null,
            'status' => 200,
            'headers' => [],
        ];
    }

    /**
     * @return array{errors: list<string>, scopes: string, grantTypes: string, redirectUri: ?string}
     */
    private function validateClientInput(
        string $name,
        string $rawScopes,
        string $rawGrantTypes,
        string $redirectUri,
    ): array {
        $errors = [];

        $trimmedName = trim($name);
        if ($trimmedName === '' || mb_strlen($trimmedName, 'UTF-8') < 2 || mb_strlen($trimmedName, 'UTF-8') > 120) {
            $errors[] = 'Informe um nome válido para a conta OAuth2 (entre 2 e 120 caracteres).';
        }

        $scopes = OAuthClient::splitTokens($rawScopes);
        if ($scopes === []) {
            $errors[] = 'Informe ao menos um escopo (ex.: read, write).';
        } else {
            foreach ($scopes as $scope) {
                if (preg_match('/^[a-zA-Z0-9._:-]{1,48}$/', $scope) !== 1) {
                    $errors[] = sprintf('Escopo inválido: "%s". Use apenas letras, números, ponto, traço, sublinhado ou dois-pontos.', $scope);
                    break;
                }
            }
        }
        $normalizedScopes = implode(' ', $scopes);
        if (strlen($normalizedScopes) > 255) {
            $errors[] = 'A lista de escopos excede o limite de 255 caracteres.';
        }

        $grants = OAuthClient::splitTokens($rawGrantTypes);
        if ($grants === []) {
            $grants = ['client_credentials'];
        }
        foreach ($grants as $grant) {
            if (!in_array($grant, self::SUPPORTED_GRANT_TYPES, true)) {
                $errors[] = sprintf('Grant type não suportado: "%s". Suportado: client_credentials.', $grant);
                break;
            }
        }
        $normalizedGrants = implode(' ', $grants);

        $trimmedRedirect = trim($redirectUri);
        $validRedirect = null;
        if ($trimmedRedirect !== '') {
            $parsedScheme = strtolower((string) parse_url($trimmedRedirect, PHP_URL_SCHEME));
            if (
                filter_var($trimmedRedirect, FILTER_VALIDATE_URL) === false
                || !in_array($parsedScheme, ['http', 'https'], true)
                || strlen($trimmedRedirect) > 500
            ) {
                $errors[] = 'A Redirect URI deve ser uma URL HTTP/HTTPS válida (máx. 500 caracteres).';
            } else {
                $validRedirect = $trimmedRedirect;
            }
        }

        return [
            'errors' => $errors,
            'scopes' => $normalizedScopes,
            'grantTypes' => $normalizedGrants,
            'redirectUri' => $validRedirect,
        ];
    }

    /**
     * @param array<string, mixed> $details
     */
    private function safeAudit(
        int $userId,
        string $action,
        ?string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        try {
            $this->auditLog->record($userId, $action, 'oauth', $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria OAuth2', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
