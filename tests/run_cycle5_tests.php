<?php

declare(strict_types=1);

use App\Controllers\OAuthController;
use App\Core\Autoloader;
use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\OAuth2Middleware;
use App\Middleware\RoleMiddleware;
use App\Models\AuditRecorderInterface;
use App\Models\OAuthAccessToken;
use App\Models\OAuthClient;
use App\Models\OAuthStoreInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Services\AuthProviderInterface;
use App\Services\OAuth2Service;
use App\Services\PasswordService;
use App\Views\Layout\Alerts;
use App\Views\Layout\Footer;
use App\Views\Layout\Header;
use App\Views\Layout\LayoutView;
use App\Views\Layout\Sidebar;
use App\Views\OAuth\OAuthView;

$basePath = dirname(__DIR__);
require_once $basePath . '/app/Core/Autoloader.php';

$autoloader = new Autoloader($basePath . '/app', 'App\\');
$autoloader->register();

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $label): void
{
    global $passed, $failed;

    if ($condition) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

function assertSame(mixed $expected, mixed $actual, string $label): void
{
    assertTrue($expected === $actual, $label);
}

// Store OAuth2 em memória
$oauthStore = new class () implements OAuthStoreInterface {
    /** @var array<int, OAuthClient> */
    private array $clients = [];
    /** @var array<int, array<string, mixed>> */
    public array $tokens = [];
    private int $nextClientId = 1;
    private int $nextTokenId = 1;

    public function findAllClientsWithTokenCount(): array
    {
        $now = time();
        $result = [];
        foreach ($this->clients as $client) {
            $active = 0;
            foreach ($this->tokens as $tok) {
                if ($tok['oauth_client_id'] === $client->id && $tok['revoked_at'] === null && strtotime($tok['expires_at'] . ' UTC') > $now) {
                    $active++;
                }
            }
            $result[] = new OAuthClient(
                $client->id,
                $client->clientId,
                $client->clientSecretHash,
                $client->name,
                $client->scopes,
                $client->grantTypes,
                $client->redirectUri,
                $client->isActive,
                $client->createdAt,
                $client->updatedAt,
                $active
            );
        }

        return $result;
    }

    public function findClientById(int $id): ?OAuthClient
    {
        return $this->clients[$id] ?? null;
    }

    public function findClientByClientId(string $clientId): ?OAuthClient
    {
        foreach ($this->clients as $client) {
            if ($client->clientId === trim($clientId)) {
                return $client;
            }
        }

        return null;
    }

    public function createClient(
        string $clientId,
        string $clientSecretHash,
        string $name,
        string $scopes,
        string $grantTypes,
        ?string $redirectUri,
        bool $isActive,
    ): int {
        $id = $this->nextClientId++;
        $now = gmdate('Y-m-d H:i:s');
        $this->clients[$id] = new OAuthClient($id, $clientId, $clientSecretHash, $name, $scopes, $grantTypes, $redirectUri, $isActive, $now, $now);

        return $id;
    }

    public function updateClient(int $id, string $name, string $scopes, string $grantTypes, ?string $redirectUri, bool $isActive): void
    {
        $old = $this->clients[$id];
        $this->clients[$id] = new OAuthClient($id, $old->clientId, $old->clientSecretHash, $name, $scopes, $grantTypes, $redirectUri, $isActive, $old->createdAt, gmdate('Y-m-d H:i:s'));
    }

    public function updateClientSecretHash(int $id, string $newSecretHash): void
    {
        $old = $this->clients[$id];
        $this->clients[$id] = new OAuthClient($id, $old->clientId, $newSecretHash, $old->name, $old->scopes, $old->grantTypes, $old->redirectUri, $old->isActive, $old->createdAt, gmdate('Y-m-d H:i:s'));
    }

    public function setClientActive(int $id, bool $isActive): void
    {
        $old = $this->clients[$id];
        $this->clients[$id] = new OAuthClient($id, $old->clientId, $old->clientSecretHash, $old->name, $old->scopes, $old->grantTypes, $old->redirectUri, $isActive, $old->createdAt, gmdate('Y-m-d H:i:s'));
    }

    public function deleteClient(int $id): void
    {
        unset($this->clients[$id]);
        foreach ($this->tokens as $tid => $tok) {
            if ($tok['oauth_client_id'] === $id) {
                unset($this->tokens[$tid]);
            }
        }
    }

    public function createAccessToken(string $tokenHash, int $oauthClientId, string $scopes, string $expiresAtUtc): int
    {
        $id = $this->nextTokenId++;
        $this->tokens[$id] = [
            'id' => $id,
            'token_hash' => $tokenHash,
            'oauth_client_id' => $oauthClientId,
            'scopes' => $scopes,
            'expires_at' => $expiresAtUtc,
            'revoked_at' => null,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];

        return $id;
    }

    public function findAccessTokenByHash(string $tokenHash): ?OAuthAccessToken
    {
        foreach ($this->tokens as $tok) {
            if ($tok['token_hash'] === $tokenHash) {
                $client = $this->clients[$tok['oauth_client_id']] ?? null;
                if ($client === null) {
                    return null;
                }

                return new OAuthAccessToken(
                    $tok['id'],
                    $tok['token_hash'],
                    $tok['oauth_client_id'],
                    $client->clientId,
                    $client->name,
                    $client->isActive,
                    $tok['scopes'],
                    $tok['expires_at'],
                    $tok['revoked_at'],
                    $tok['created_at'],
                    $client->scopes
                );
            }
        }

        return null;
    }

    public function findRecentTokens(int $limit = 50): array
    {
        $list = [];
        foreach (array_reverse($this->tokens, true) as $tok) {
            $client = $this->clients[$tok['oauth_client_id']] ?? null;
            if ($client === null) {
                continue;
            }
            $list[] = new OAuthAccessToken(
                $tok['id'],
                $tok['token_hash'],
                $tok['oauth_client_id'],
                $client->clientId,
                $client->name,
                $client->isActive,
                $tok['scopes'],
                $tok['expires_at'],
                $tok['revoked_at'],
                $tok['created_at'],
                $client->scopes
            );
            if (count($list) >= $limit) {
                break;
            }
        }

        return $list;
    }

    public function revokeTokenById(int $tokenId): bool
    {
        if (!isset($this->tokens[$tokenId]) || $this->tokens[$tokenId]['revoked_at'] !== null) {
            return false;
        }
        $this->tokens[$tokenId]['revoked_at'] = gmdate('Y-m-d H:i:s');

        return true;
    }

    public function revokeAllTokensForClient(int $oauthClientId): int
    {
        $count = 0;
        foreach ($this->tokens as $tid => $tok) {
            if ($tok['oauth_client_id'] === $oauthClientId && $tok['revoked_at'] === null) {
                $this->tokens[$tid]['revoked_at'] = gmdate('Y-m-d H:i:s');
                $count++;
            }
        }

        return $count;
    }

    public function purgeExpiredAndRevokedTokens(): int
    {
        $now = time();
        $count = 0;
        foreach ($this->tokens as $tid => $tok) {
            if ($tok['revoked_at'] !== null || strtotime($tok['expires_at'] . ' UTC') <= $now) {
                unset($this->tokens[$tid]);
                $count++;
            }
        }

        return $count;
    }
};

$auditRecorder = new class () implements AuditRecorderInterface {
    /** @var list<array<string, mixed>> */
    public array $events = [];

    public function record(?int $userId, string $action, string $entityType, ?string $entityId, array $details, string $ipAddress): void
    {
        $this->events[] = [
            'user_id' => $userId,
            'action' => $action,
            'details' => $details,
        ];
    }
};

$passwordService = new PasswordService();
$logger = new Logger(sys_get_temp_dir());
$oauthService = new OAuth2Service($oauthStore, $passwordService, $auditRecorder, $logger, tokenTtlSeconds: 3600);

$devUser = new User(2, 'Dev', 'dev', 'dev@example.com', 'h', UserRole::Developer, true, '', '');
$viewerUser = new User(3, 'Viewer', 'viewer', 'viewer@example.com', 'h', UserRole::Viewer, true, '', '');

// 1. Criação de cliente OAuth2 e validações
$badGrant = $oauthService->createClient($devUser, 'App Ruim', 'read', 'password', '', true, '127.0.0.1');
assertTrue(!$badGrant['success'], 'Rejeita grant_type não suportado');

$badRedirect = $oauthService->createClient($devUser, 'App Ruim', 'read', 'client_credentials', 'javascript:alert(1)', true, '127.0.0.1');
assertTrue(!$badRedirect['success'], 'Rejeita redirect_uri com esquema não HTTP/HTTPS');

$created = $oauthService->createClient($devUser, 'Integração ERP', 'read write', 'client_credentials', '', true, '127.0.0.1');
assertTrue($created['success'], 'Cria conta OAuth2 com sucesso');
$clientId = (string) $created['clientId'];
$plainSecret = (string) $created['plainSecret'];
$clientDbId = (int) $created['id'];
assertTrue(str_starts_with($clientId, 'cli_') && str_starts_with($plainSecret, 'sec_'), 'Gera client_id e client_secret seguros');

$storedClient = $oauthStore->findClientById($clientDbId);
assertTrue($storedClient !== null && $storedClient->clientSecretHash !== $plainSecret, 'client_secret salvo como hash (nunca em texto claro)');
assertTrue($passwordService->verify($plainSecret, $storedClient->clientSecretHash), 'client_secret_hash valida corretamente');

// 2. POST /oauth/token (RFC 6749)
$missingGrant = $oauthService->issueClientCredentialsToken(Request::create('POST', '/oauth/token'));
assertSame(400, $missingGrant->statusCode(), 'POST /oauth/token retorna 400 sem grant_type');

$unsupportedGrant = $oauthService->issueClientCredentialsToken(
    Request::create('POST', '/oauth/token', bodyParams: ['grant_type' => 'password'])
);
assertSame(400, $unsupportedGrant->statusCode(), 'POST /oauth/token retorna 400 para grant_type não suportado');

$basicHeader = 'Basic ' . base64_encode($clientId . ':' . $plainSecret);
$dualAuth = $oauthService->issueClientCredentialsToken(
    Request::create(
        'POST',
        '/oauth/token',
        bodyParams: ['grant_type' => 'client_credentials', 'client_id' => $clientId, 'client_secret' => $plainSecret],
        headers: ['Authorization' => $basicHeader]
    )
);
assertSame(400, $dualAuth->statusCode(), 'POST /oauth/token rejeita envio simultâneo de Basic Auth e credenciais no body');

$wrongSecretRes = $oauthService->issueClientCredentialsToken(
    Request::create(
        'POST',
        '/oauth/token',
        bodyParams: ['grant_type' => 'client_credentials'],
        headers: ['Authorization' => 'Basic ' . base64_encode($clientId . ':sec_errado')]
    )
);
assertSame(401, $wrongSecretRes->statusCode(), 'POST /oauth/token retorna 401 para client_secret incorreto');
assertSame('Basic realm="OAuth2"', $wrongSecretRes->header('WWW-Authenticate'), '401 em Basic Auth inclui WWW-Authenticate: Basic');

$tokenResBasic = $oauthService->issueClientCredentialsToken(
    Request::create(
        'POST',
        '/oauth/token',
        bodyParams: ['grant_type' => 'client_credentials'],
        headers: ['Authorization' => $basicHeader]
    )
);
assertSame(200, $tokenResBasic->statusCode(), 'POST /oauth/token emite token via Authorization Basic');
assertSame('no-store', $tokenResBasic->header('Cache-Control'), 'POST /oauth/token envia Cache-Control: no-store');
$tokenPayload = json_decode($tokenResBasic->body(), true);
assertTrue(is_array($tokenPayload) && $tokenPayload['token_type'] === 'Bearer' && $tokenPayload['expires_in'] === 3600, 'Resposta segue formato RFC 6749');
assertSame('read write', $tokenPayload['scope'] ?? null, 'Escopos padrão do cliente concedidos quando omitidos');
$fullAccessToken = (string) $tokenPayload['access_token'];
assertSame(64, strlen($fullAccessToken), 'Token opaco possui 64 caracteres hex (256 bits)');

// Garante que o banco armazena APENAS hash SHA-256 e nunca o token em texto claro
$storedTokenRow = array_values($oauthStore->tokens)[0];
assertTrue($storedTokenRow['token_hash'] !== $fullAccessToken, 'Token nunca é armazenado em texto claro');
assertSame(hash('sha256', $fullAccessToken), $storedTokenRow['token_hash'], 'Token armazenado como hash SHA-256');

// Emissão via body (form) com subconjunto de escopo
$readOnlyTokenRes = $oauthService->issueClientCredentialsToken(
    Request::create(
        'POST',
        '/oauth/token',
        bodyParams: [
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $plainSecret,
            'scope' => 'read',
        ]
    )
);
assertSame(200, $readOnlyTokenRes->statusCode(), 'POST /oauth/token emite token via body form-urlencoded');
$readOnlyPayload = json_decode($readOnlyTokenRes->body(), true);
assertSame('read', $readOnlyPayload['scope'] ?? null, 'Concede apenas o subconjunto de escopo solicitado');
$readOnlyToken = (string) $readOnlyPayload['access_token'];

// Escopo não autorizado via JSON
$invalidScopeRes = $oauthService->issueClientCredentialsToken(
    Request::create(
        'POST',
        '/oauth/token',
        headers: ['Content-Type' => 'application/json'],
        rawBody: (string) json_encode([
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $plainSecret,
            'scope' => 'read admin',
        ])
    )
);
assertSame(400, $invalidScopeRes->statusCode(), 'POST /oauth/token rejeita escopo não autorizado com 400');

// 3. OAuth2Middleware (401, 403, 200, revogação, cliente inativo, expiração)
$capturedAuth = null;
$protectedHandler = static fn (Request $r): Response => Response::json(['ok' => true]);

$writeMw = new OAuth2Middleware($oauthService, requiredScope: 'write', onAuthenticated: static function (array $auth) use (&$capturedAuth): void {
    $capturedAuth = $auth;
});

$noTokenRes = $writeMw(Request::create('GET', '/api/v1/orders'), $protectedHandler);
assertSame(401, $noTokenRes->statusCode(), 'OAuth2Middleware retorna 401 quando Bearer token está ausente');
assertSame('Bearer realm="API"', $noTokenRes->header('WWW-Authenticate'), '401 envia WWW-Authenticate: Bearer');

$insufficientScopeRes = $writeMw(
    Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $readOnlyToken]),
    $protectedHandler
);
assertSame(403, $insufficientScopeRes->statusCode(), 'OAuth2Middleware retorna 403 quando falta required_scope');

$validAuthRes = $writeMw(
    Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $fullAccessToken]),
    $protectedHandler
);
assertSame(200, $validAuthRes->statusCode(), 'OAuth2Middleware permite acesso com token e escopo válidos');
assertSame($clientId, $capturedAuth['client_id'] ?? null, 'OAuth2Middleware disponibiliza contexto $auth');

// Rejeição de Bearer token excessivamente longo (anti-DoS)
$oversizedTokenRes = $writeMw(
    Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . str_repeat('a', 300)]),
    $protectedHandler
);
assertSame(401, $oversizedTokenRes->statusCode(), 'OAuth2Middleware rejeita Bearer token acima de 256 caracteres com 401');

// Remover escopo do cliente revoga imediatamente esse escopo em tokens já emitidos
$oauthService->updateClient($devUser, $clientDbId, 'Integração ERP', 'read', 'client_credentials', '', true, '127.0.0.1');
$scopeRemovedRes = $writeMw(
    Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $fullAccessToken]),
    $protectedHandler
);
assertSame(403, $scopeRemovedRes->statusCode(), 'Remover escopo write do cliente revoga imediatamente o escopo em tokens ativos (403)');
$oauthService->updateClient($devUser, $clientDbId, 'Integração ERP', 'read write', 'client_credentials', '', true, '127.0.0.1');

// Revogação imediata
$oauthService->revokeToken($devUser, (int) $storedTokenRow['id'], '127.0.0.1');
$revokedRes = $writeMw(
    Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $fullAccessToken]),
    $protectedHandler
);
assertSame(401, $revokedRes->statusCode(), 'Token revogado é rejeitado imediatamente com 401');

// Cliente desativado invalida token ativo imediatamente
$readMw = new OAuth2Middleware($oauthService, requiredScope: 'read');
assertSame(
    200,
    $readMw(Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $readOnlyToken]), $protectedHandler)->statusCode(),
    'Token readOnly funciona enquanto cliente está ativo'
);
$oauthService->toggleClientStatus($devUser, $clientDbId, '127.0.0.1');
assertSame(
    401,
    $readMw(Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $readOnlyToken]), $protectedHandler)->statusCode(),
    'Desativar cliente OAuth2 invalida imediatamente tokens ativos (401)'
);

// Regeneração de secret e expurgo de tokens
$oauthService->toggleClientStatus($devUser, $clientDbId, '127.0.0.1');
$regen = $oauthService->regenerateSecret($devUser, $clientDbId, '127.0.0.1');
assertTrue($regen['success'] && $regen['plainSecret'] !== $plainSecret, 'Regenera client_secret gerando novo valor');

// Força expiração do segundo token e testa purgeExpiredTokens
$oauthStore->tokens[2]['expires_at'] = gmdate('Y-m-d H:i:s', time() - 60);
assertSame(
    401,
    $readMw(Request::create('GET', '/api/v1/orders', headers: ['Authorization' => 'Bearer ' . $readOnlyToken]), $protectedHandler)->statusCode(),
    'Token expirado é rejeitado com 401'
);
$purged = $oauthService->purgeExpiredTokens($devUser, '127.0.0.1');
assertSame(2, $purged, 'purgeExpiredTokens remove tokens expirados e revogados');

// Auditoria sem segredos
$auditJson = json_encode($auditRecorder->events) ?: '';
assertTrue(!str_contains($auditJson, $plainSecret) && !str_contains($auditJson, (string) $regen['plainSecret']) && !str_contains($auditJson, $fullAccessToken), 'Audit logs nunca registram client_secret nem access_token');

// 4. OAuthView + exibição única do client_secret + RBAC
$session = new Session(idleTimeoutSeconds: 1800, useNativeSession: false);
$session->start(false);
$csrf = new Csrf($session);
$security = new Security();
$layoutView = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf),
    sidebar: new Sidebar($security, $csrf),
    footer: new Footer($security, $csrf),
    alerts: new Alerts($security, $csrf),
);
$oauthView = new OAuthView($security, $csrf, $layoutView, 'http://localhost:8000');

$makeProvider = static function (?User $user): AuthProviderInterface {
    return new readonly class ($user) implements AuthProviderInterface {
        public function __construct(private ?User $user)
        {
        }

        public function currentUser(): ?User
        {
            return $this->user;
        }
    };
};

$controller = new OAuthController($makeProvider($devUser), $oauthService, $oauthView, $session);
$storeRes = $controller->store(Request::create('POST', '/admin/oauth', bodyParams: [
    'name' => 'Cliente <script>x()</script>',
    'scopes' => 'read write',
    'grant_types' => 'client_credentials',
    'is_active' => '1',
]));
assertSame(302, $storeRes->statusCode(), 'OAuthController::store redireciona após criar conta');

$firstIndex = $controller->index(Request::create('GET', '/admin/oauth'));
assertTrue(str_contains($firstIndex->body(), 'exibição única') && str_contains($firstIndex->body(), 'sec_'), 'client_secret é exibido uma única vez no primeiro index após criação');
assertTrue(!str_contains($firstIndex->body(), '<script>x()</script>'), 'OAuthView escapa XSS no nome do cliente');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $firstIndex->body()) !== 1, 'OAuthView não contém JS/CSS inline');

$secondIndex = $controller->index(Request::create('GET', '/admin/oauth'));
assertTrue(!str_contains($secondIndex->body(), 'exibição única') && !str_contains($secondIndex->body(), 'sec_'), 'client_secret desaparece permanentemente após primeira exibição');

// RBAC: viewer bloqueado com 403, developer permitido com 200
$viewerRouter = new Router();
$viewerRouter->get('/admin/oauth', $controller->index(...), [new RoleMiddleware($makeProvider($viewerUser), [UserRole::Admin, UserRole::Developer])]);
assertSame(403, $viewerRouter->dispatch(Request::create('GET', '/admin/oauth'))->statusCode(), 'Rota /admin/oauth bloqueia viewer com HTTP 403');

$devRouter = new Router();
$devRouter->get('/admin/oauth', $controller->index(...), [new RoleMiddleware($makeProvider($devUser), [UserRole::Admin, UserRole::Developer])]);
assertSame(200, $devRouter->dispatch(Request::create('GET', '/admin/oauth'))->statusCode(), 'Rota /admin/oauth retorna HTTP 200 para developer');

echo sprintf("\nResumo Ciclo 5: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
