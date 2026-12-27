<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Controllers\ApiEngineController;
use App\Controllers\EndpointsController;
use App\Core\Autoloader;
use App\Core\Crypto;
use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\RateLimitMiddleware;
use App\Middleware\RoleMiddleware;
use App\Models\ApiDatabase;
use App\Models\ApiDatabaseStoreInterface;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use App\Models\AuditRecorderInterface;
use App\Models\EndpointStoreInterface;
use App\Models\OAuthAccessToken;
use App\Models\OAuthClient;
use App\Models\OAuthStoreInterface;
use App\Models\RateLimitStoreInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Services\ApiEngineService;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Services\DatabaseConnectorInterface;
use App\Services\EndpointExecutor;
use App\Services\EndpointService;
use App\Services\OAuth2Service;
use App\Services\PasswordService;
use App\Services\PhpRoutineValidator;
use App\Services\UploadService;
use App\Views\Endpoints\EndpointsView;
use App\Views\Layout\Alerts;
use App\Views\Layout\Footer;
use App\Views\Layout\Header;
use App\Views\Layout\LayoutView;
use App\Views\Layout\Sidebar;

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

$tmpDir = sys_get_temp_dir() . '/api_builder_c6_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0750, true);

$security = new Security();
$logger = new Logger(sys_get_temp_dir());
$validator = new PhpRoutineValidator();
$uploadService = new UploadService($tmpDir, $validator, $security, maxUploadKb: 64);

// 1. PhpRoutineValidator
$validCode = "<?php\ndeclare(strict_types=1);\n// \$db->exec() deve ser permitido\nif (\$db !== null) { \$db->exec('SELECT 1'); }\nreturn \$response->json(['ok' => true]);\n";
assertTrue($validator->validate($validCode)['valid'], 'PhpRoutineValidator aceita rotina válida (incluindo método $db->exec)');
assertTrue(!$validator->validate("<?php echo 'a\0b';")['valid'], 'PhpRoutineValidator rejeita null byte');
assertTrue(!$validator->validate("return ['sem tag'];")['valid'], 'PhpRoutineValidator exige abertura <?php');
assertTrue(!$validator->validate("<?php return [;")['valid'], 'PhpRoutineValidator detecta erro de sintaxe (ParseError)');
assertTrue(!$validator->validate("<?php exec('whoami');")['valid'], 'PhpRoutineValidator bloqueia chamada direta exec()');
assertTrue(!$validator->validate("<?php \\shell_exec('id');")['valid'], 'PhpRoutineValidator bloqueia chamada \\shell_exec()');
assertTrue(!$validator->validate("<?php eval('return 1;');")['valid'], 'PhpRoutineValidator bloqueia eval()');
assertTrue(!$validator->validate("<?php \$x = `ls`;")['valid'], 'PhpRoutineValidator bloqueia crases (`...`)');
assertTrue(!$validator->validate("<?php echo 1; ?" . "><h1>HTML</h1>")['valid'], 'PhpRoutineValidator rejeita HTML solto fora de <?php');

// 2. UploadService
$badExtFile = $tmpDir . '/tmp_bad.txt';
file_put_contents($badExtFile, "<?php return ['ok' => true];");
$badExtRes = $uploadService->storeUploadedScript([
    'name' => 'script.txt',
    'tmp_name' => $badExtFile,
    'size' => filesize($badExtFile),
    'error' => UPLOAD_ERR_OK,
], 1, 1);
assertTrue(!$badExtRes['success'], 'UploadService rejeita extensão diferente de .php');

$fakeBinFile = $tmpDir . '/tmp_bin.php';
file_put_contents($fakeBinFile, "\x89PNG\r\n\x1a\n" . random_bytes(32));
$badMimeRes = $uploadService->storeUploadedScript([
    'name' => 'imagem.php',
    'tmp_name' => $fakeBinFile,
    'size' => filesize($fakeBinFile),
    'error' => UPLOAD_ERR_OK,
], 1, 1);
assertTrue(!$badMimeRes['success'], 'UploadService rejeita MIME binário disfarçado de .php');

$goodPhpFile = $tmpDir . '/tmp_good.php';
file_put_contents($goodPhpFile, "<?php\nreturn \$response->json(['from' => 'upload']);\n");
$goodUploadRes = $uploadService->storeUploadedScript([
    'name' => '../../malicioso.php',
    'tmp_name' => $goodPhpFile,
    'size' => filesize($goodPhpFile),
    'error' => UPLOAD_ERR_OK,
], 1, 1);
assertTrue($goodUploadRes['success'], 'UploadService aceita script .php válido');
assertTrue(
    is_string($goodUploadRes['scriptPath'])
    && str_starts_with($goodUploadRes['scriptPath'], 'upload_m1_v1_')
    && !str_contains($goodUploadRes['scriptPath'], 'malicioso'),
    'UploadService renomeia arquivo de forma segura sem reutilizar nome original'
);
assertSame(null, $uploadService->resolveSafeScriptPath('../AGENTS.md'), 'UploadService bloqueia path traversal em resolveSafeScriptPath');
@unlink($badExtFile);
@unlink($fakeBinFile);
@unlink($goodPhpFile);

// Doubles em memória para EndpointStore, ApiDatabaseStore, OAuthStore, AuditRecorder
$endpointStore = new class () implements EndpointStoreInterface {
    /** @var array<int, ApiEndpoint> */
    public array $endpoints = [];
    /** @var array<int, ApiEndpointMethod> */
    public array $methods = [];
    /** @var array<int, ApiRoutine> */
    public array $routines = [];
    /** @var list<array<string, mixed>> */
    public array $requestLogs = [];
    private int $epSeq = 1;
    private int $mSeq = 1;
    private int $rSeq = 1;

    public function findAllEndpoints(): array { return array_values($this->endpoints); }
    public function findAllActiveEndpoints(): array
    {
        return array_values(array_filter($this->endpoints, static fn (ApiEndpoint $e): bool => $e->isActive));
    }
    public function findEndpointById(int $id): ?ApiEndpoint { return $this->endpoints[$id] ?? null; }
    public function existsEndpointByPath(string $path, ?int $excludeId = null): bool
    {
        foreach ($this->endpoints as $e) {
            if ($excludeId !== null && $e->id === $excludeId) continue;
            if ($e->path === $path) return true;
        }
        return false;
    }
    public function createEndpoint(string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): int
    {
        $id = $this->epSeq++;
        $this->endpoints[$id] = new ApiEndpoint($id, $path, $description, $apiDatabaseId, $isActive, '', '');
        return $id;
    }
    public function updateEndpoint(int $id, string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): void
    {
        $this->endpoints[$id] = new ApiEndpoint($id, $path, $description, $apiDatabaseId, $isActive, '', '');
    }
    public function setEndpointActive(int $id, bool $isActive): void
    {
        $old = $this->endpoints[$id];
        $this->endpoints[$id] = new ApiEndpoint($id, $old->path, $old->description, $old->apiDatabaseId, $isActive, '', '');
    }
    public function deleteEndpoint(int $id): void { unset($this->endpoints[$id]); }
    public function findMethodsByEndpointId(int $endpointId): array
    {
        return array_values(array_filter($this->methods, static fn (ApiEndpointMethod $m): bool => $m->endpointId === $endpointId));
    }
    public function findAllActiveMethods(): array
    {
        return array_values(array_filter($this->methods, static fn (ApiEndpointMethod $m): bool => $m->isActive));
    }
    public function findMethodById(int $methodId): ?ApiEndpointMethod { return $this->methods[$methodId] ?? null; }
    public function existsMethod(int $endpointId, string $httpMethod, ?int $excludeMethodId = null): bool
    {
        foreach ($this->methods as $m) {
            if ($excludeMethodId !== null && $m->id === $excludeMethodId) continue;
            if ($m->endpointId === $endpointId && $m->httpMethod === strtoupper($httpMethod)) return true;
        }
        return false;
    }
    public function createMethod(int $endpointId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): int
    {
        $id = $this->mSeq++;
        $this->methods[$id] = new ApiEndpointMethod($id, $endpointId, strtoupper($httpMethod), $apiDatabaseId, $requiresOAuth, $requiredScope, $defaultHeadersJson, $routineType, $isActive, '', '');
        return $id;
    }
    public function updateMethod(int $methodId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): void
    {
        $old = $this->methods[$methodId];
        $this->methods[$methodId] = new ApiEndpointMethod($methodId, $old->endpointId, strtoupper($httpMethod), $apiDatabaseId, $requiresOAuth, $requiredScope, $defaultHeadersJson, $routineType, $isActive, '', '');
    }
    public function setMethodRoutineType(int $methodId, string $routineType): void
    {
        $old = $this->methods[$methodId];
        $this->methods[$methodId] = new ApiEndpointMethod($methodId, $old->endpointId, $old->httpMethod, $old->apiDatabaseId, $old->requiresOAuth, $old->requiredScope, $old->defaultHeadersJson, $routineType, $old->isActive, '', '');
    }
    public function deleteMethod(int $methodId): void { unset($this->methods[$methodId]); }
    public function findRoutinesByMethodId(int $methodId): array
    {
        $list = array_values(array_filter($this->routines, static fn (ApiRoutine $r): bool => $r->endpointMethodId === $methodId));
        usort($list, static fn (ApiRoutine $a, ApiRoutine $b): int => $b->version <=> $a->version);
        return $list;
    }
    public function findActiveRoutineByMethodId(int $methodId): ?ApiRoutine
    {
        foreach ($this->routines as $r) {
            if ($r->endpointMethodId === $methodId && $r->isActive) return $r;
        }
        return null;
    }
    public function findRoutineById(int $routineId): ?ApiRoutine { return $this->routines[$routineId] ?? null; }
    public function getNextRoutineVersion(int $methodId): int
    {
        $max = 0;
        foreach ($this->routines as $r) {
            if ($r->endpointMethodId === $methodId && $r->version > $max) $max = $r->version;
        }
        return $max + 1;
    }
    public function createRoutineVersion(int $methodId, int $version, ?string $sourceCode, ?string $scriptPath, ?int $createdBy): int
    {
        foreach ($this->routines as $rid => $r) {
            if ($r->endpointMethodId === $methodId && $r->isActive) {
                $this->routines[$rid] = new ApiRoutine($r->id, $r->endpointMethodId, $r->version, $r->sourceCode, $r->scriptPath, false, $r->createdBy, $r->createdAt);
            }
        }
        $id = $this->rSeq++;
        $this->routines[$id] = new ApiRoutine($id, $methodId, $version, $sourceCode, $scriptPath, true, $createdBy, gmdate('Y-m-d H:i:s'));
        return $id;
    }
    public function activateRoutineVersion(int $methodId, int $routineId): bool
    {
        if (!isset($this->routines[$routineId]) || $this->routines[$routineId]->endpointMethodId !== $methodId) return false;
        foreach ($this->routines as $rid => $r) {
            if ($r->endpointMethodId === $methodId) {
                $this->routines[$rid] = new ApiRoutine($r->id, $r->endpointMethodId, $r->version, $r->sourceCode, $r->scriptPath, $rid === $routineId, $r->createdBy, $r->createdAt);
            }
        }
        return true;
    }
    public function recordApiRequestLog(?int $endpointId, string $path, string $httpMethod, string $ipAddress, int $httpStatus, int $durationMs, ?int $oauthClientId): void
    {
        $this->requestLogs[] = [
            'endpoint_id' => $endpointId,
            'path' => $path,
            'http_method' => $httpMethod,
            'http_status' => $httpStatus,
            'oauth_client_id' => $oauthClientId,
        ];
    }
};

$crypto = new Crypto(Crypto::generateHexKey());
$dbStore = new class ($crypto) implements ApiDatabaseStoreInterface {
    /** @var array<int, ApiDatabase> */
    public array $items = [];
    public function __construct(Crypto $crypto)
    {
        $this->items[1] = new ApiDatabase(1, 'Banco Ativo', '127.0.0.1', 3306, 'api_active', 'u', $crypto->encrypt('p'), 'utf8mb4', true, '', '');
        $this->items[2] = new ApiDatabase(2, 'Banco Inativo', '127.0.0.1', 3306, 'api_inactive', 'u', $crypto->encrypt('p'), 'utf8mb4', false, '', '');
    }
    public function findAllWithUsageCount(): array { return array_values($this->items); }
    public function findById(int $id): ?ApiDatabase { return $this->items[$id] ?? null; }
    public function existsByName(string $name, ?int $excludeId = null): bool { return false; }
    public function countUsage(int $id): int { return 0; }
    public function create(string $name, string $host, int $port, string $databaseName, string $username, string $passwordEncrypted, string $charset, bool $isActive): int { return 0; }
    public function update(int $id, string $name, string $host, int $port, string $databaseName, string $username, string $passwordEncrypted, string $charset, bool $isActive): void {}
    public function setActive(int $id, bool $isActive): void {}
    public function delete(int $id): void {}
};

$sqliteConnector = new class () implements DatabaseConnectorInterface {
    public function createConnection(string $host, int $port, string $databaseName, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5, bool $forceUtc = false): PDO
    {
        return new PDO('sqlite::memory:');
    }
    public function createServerConnection(string $host, int $port, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5): PDO
    {
        return new PDO('sqlite::memory:');
    }
};

$auditRecorder = new class () implements AuditRecorderInterface {
    public function record(?int $userId, string $action, string $entityType, ?string $entityId, array $details, string $ipAddress): void {}
};

$oauthStore = new class () implements OAuthStoreInterface {
    /** @var array<int, OAuthClient> */
    private array $clients = [];
    /** @var array<string, OAuthAccessToken> */
    private array $tokensByHash = [];
    private int $cSeq = 1;
    private int $tSeq = 1;
    public function findAllClientsWithTokenCount(): array { return array_values($this->clients); }
    public function findClientById(int $id): ?OAuthClient { return $this->clients[$id] ?? null; }
    public function findClientByClientId(string $clientId): ?OAuthClient
    {
        foreach ($this->clients as $c) { if ($c->clientId === $clientId) return $c; }
        return null;
    }
    public function createClient(string $clientId, string $clientSecretHash, string $name, string $scopes, string $grantTypes, ?string $redirectUri, bool $isActive): int
    {
        $id = $this->cSeq++;
        $this->clients[$id] = new OAuthClient($id, $clientId, $clientSecretHash, $name, $scopes, $grantTypes, $redirectUri, $isActive, '', '');
        return $id;
    }
    public function updateClient(int $id, string $name, string $scopes, string $grantTypes, ?string $redirectUri, bool $isActive): void {}
    public function updateClientSecretHash(int $id, string $newSecretHash): void {}
    public function setClientActive(int $id, bool $isActive): void {}
    public function deleteClient(int $id): void {}
    public function createAccessToken(string $tokenHash, int $oauthClientId, string $scopes, string $expiresAtUtc): int
    {
        $id = $this->tSeq++;
        $c = $this->clients[$oauthClientId];
        $this->tokensByHash[$tokenHash] = new OAuthAccessToken($id, $tokenHash, $oauthClientId, $c->clientId, $c->name, $c->isActive, $scopes, $expiresAtUtc, null, '', $c->scopes);
        return $id;
    }
    public function findAccessTokenByHash(string $tokenHash): ?OAuthAccessToken { return $this->tokensByHash[$tokenHash] ?? null; }
    public function findRecentTokens(int $limit = 50): array { return array_values($this->tokensByHash); }
    public function revokeTokenById(int $tokenId): bool { return false; }
    public function revokeAllTokensForClient(int $oauthClientId): int { return 0; }
    public function purgeExpiredAndRevokedTokens(): int { return 0; }
};

$config = AppConfig::fromEnv(['DB_NAME' => 'builder_main'], $basePath);
$dbService = new DatabaseConnectionService($dbStore, $sqliteConnector, $crypto, $security, $auditRecorder, $logger, $config);
$passwordService = new PasswordService();
$oauthService = new OAuth2Service($oauthStore, $passwordService, $auditRecorder, $logger);
$endpointService = new EndpointService($endpointStore, $dbStore, $validator, $uploadService, $auditRecorder, $logger);
$executor = new EndpointExecutor($uploadService, $validator, $logger, timeoutSeconds: 15, exposeDebugErrors: false);
$engine = new ApiEngineService($endpointStore, $executor, $oauthService, $dbService, $logger);

$devUser = new User(2, 'Dev', 'dev', 'dev@example.com', 'h', UserRole::Developer, true, '', '');
$viewerUser = new User(3, 'Viewer', 'viewer', 'viewer@example.com', 'h', UserRole::Viewer, true, '', '');

// 3. EndpointService validações de rota /api/...
assertTrue(!$endpointService->createEndpoint($devUser, '/admin/hack', '', null, true, '127.0.0.1')['success'], 'EndpointService rejeita rota fora do prefixo /api/');
assertTrue(!$endpointService->createEndpoint($devUser, '/api/health', '', null, true, '127.0.0.1')['success'], 'EndpointService rejeita rota reservada /api/health');
assertTrue(!$endpointService->createEndpoint($devUser, '/api/v1/{id}/x/{id}', '', null, true, '127.0.0.1')['success'], 'EndpointService rejeita parâmetro dinâmico duplicado');

// Cria rotas estática e dinâmica para testar precedência
$epDyn = $endpointService->createEndpoint($devUser, '/api/v1/users///{id}/', 'Usuário por ID', 1, true, '127.0.0.1');
assertTrue($epDyn['success'], 'Cria endpoint dinâmico /api/v1/users/{id}');
assertSame('/api/v1/users/{id}', $endpointStore->findEndpointById((int) $epDyn['endpointId'])->path, 'Normaliza caminho do endpoint');

$epStatic = $endpointService->createEndpoint($devUser, '/api/v1/users/me', 'Perfil autenticado', null, true, '127.0.0.1');
assertTrue($epStatic['success'], 'Cria endpoint estático /api/v1/users/me');

$epStructuralConflict = $endpointService->createEndpoint($devUser, '/api/v1/users/{userId}', 'Conflito estrutural', null, true, '127.0.0.1');
assertTrue(!$epStructuralConflict['success'], 'EndpointService bloqueia rota dinâmica estruturalmente idêntica ({userId} vs {id})');

$badHeaderMethod = $endpointService->createMethod($devUser, (int) $epStatic['endpointId'], 'POST', null, false, '', '{"Set-Cookie":"a=1"}', 'inline_code', true, '127.0.0.1');
assertTrue(!$badHeaderMethod['success'], 'EndpointService bloqueia cabeçalho proibido Set-Cookie em default_headers_json');

// Verbo GET dinâmico (público, com header padrão, testa Closure estática, $db, descarte de echo e retorno Response)
$mDynGet = $endpointService->createMethod($devUser, (int) $epDyn['endpointId'], 'GET', null, false, '', '{"X-Custom-Api":"v1"}', 'inline_code', true, '127.0.0.1');
$saveDynRoutine = $endpointService->saveInlineRoutine(
    $devUser,
    (int) $epDyn['endpointId'],
    (int) $mDynGet['methodId'],
    "<?php\necho 'LIXO ACIDENTAL';\nreturn \$response->json(['source' => 'dynamic', 'id' => \$params['id'], 'has_this' => isset(\$this), 'has_db' => (\$db instanceof PDO)], 200);\n",
    '127.0.0.1'
);
assertTrue($saveDynRoutine['success'] && $saveDynRoutine['version'] === 1, 'Salva rotina inline v1');

// Verbo POST dinâmico retornando array puro + verbo PUT retornando null (204)
$mDynPost = $endpointService->createMethod($devUser, (int) $epDyn['endpointId'], 'POST', null, false, '', '', 'inline_code', true, '127.0.0.1');
$endpointService->saveInlineRoutine($devUser, (int) $epDyn['endpointId'], (int) $mDynPost['methodId'], "<?php\nreturn ['created' => true, 'name' => \$request->input('name')];\n", '127.0.0.1');

$mDynPut = $endpointService->createMethod($devUser, (int) $epDyn['endpointId'], 'PUT', null, false, '', '', 'inline_code', true, '127.0.0.1');
$endpointService->saveInlineRoutine($devUser, (int) $epDyn['endpointId'], (int) $mDynPut['methodId'], "<?php\nreturn null;\n", '127.0.0.1');

// Verbo PATCH com banco INATIVO (sobrescrita -> 503)
$mDynPatch = $endpointService->createMethod($devUser, (int) $epDyn['endpointId'], 'PATCH', 2, false, '', '', 'inline_code', true, '127.0.0.1');
$endpointService->saveInlineRoutine($devUser, (int) $epDyn['endpointId'], (int) $mDynPatch['methodId'], "<?php\nreturn ['never' => true];\n", '127.0.0.1');

// Verbo GET estático protegido por OAuth2 com escopo "profile:read"
$mStaticGet = $endpointService->createMethod($devUser, (int) $epStatic['endpointId'], 'GET', null, true, 'profile:read', '', 'inline_code', true, '127.0.0.1');
$endpointService->saveInlineRoutine($devUser, (int) $epStatic['endpointId'], (int) $mStaticGet['methodId'], "<?php\nreturn \$response->json(['source' => 'static', 'client' => \$auth['client_id'] ?? null]);\n", '127.0.0.1');

// 4. Execução pela ApiEngineService
$dynGetRes = $engine->handle(Request::create('GET', '/api/v1/users/42'));
assertSame(200, $dynGetRes->statusCode(), 'Engine executa rota dinâmica GET /api/v1/users/42');
assertSame('v1', $dynGetRes->header('X-Custom-Api'), 'Engine aplica default_headers_json');
assertSame('*', $dynGetRes->header('Access-Control-Allow-Origin'), 'Engine aplica headers CORS');
$dynBody = json_decode($dynGetRes->body(), true);
assertSame('42', $dynBody['id'] ?? null, 'Engine injeta parâmetro dinâmico $params["id"]');
assertSame(false, $dynBody['has_this'] ?? null, 'EndpointExecutor isola rotina em Closure estática sem $this');
assertSame(true, $dynBody['has_db'] ?? null, 'Engine herda e injeta $db do endpoint');
assertTrue(!str_contains($dynGetRes->body(), 'LIXO ACIDENTAL'), 'EndpointExecutor descarta saída echo acidental via ob_start/ob_end_clean');

// Retorno array -> JSON 200 e retorno null -> 204
$dynPostRes = $engine->handle(Request::create('POST', '/api/v1/users/42', headers: ['Content-Type' => 'application/json'], rawBody: '{"name":"Ana"}'));
assertSame(200, $dynPostRes->statusCode(), 'Retorno array é convertido em JSON 200');
assertSame('{"created":true,"name":"Ana"}', $dynPostRes->body(), 'Corpo JSON do request disponível via $request->input()');

$dynPutRes = $engine->handle(Request::create('PUT', '/api/v1/users/42'));
assertSame(204, $dynPutRes->statusCode(), 'Retorno null é convertido em 204 No Content');

// Banco inativo -> 503
$inactiveDbRes = $engine->handle(Request::create('PATCH', '/api/v1/users/42'));
assertSame(503, $inactiveDbRes->statusCode(), 'Banco vinculado inativo retorna 503 Service Unavailable');

// Preflight OPTIONS automático e 405 + Allow
$optRes = $engine->handle(Request::create('OPTIONS', '/api/v1/users/42'));
assertSame(204, $optRes->statusCode(), 'Preflight OPTIONS automático retorna 204');
assertTrue(str_contains((string) $optRes->header('Allow'), 'GET'), 'OPTIONS retorna header Allow');

$del405Res = $engine->handle(Request::create('DELETE', '/api/v1/users/42'));
assertSame(405, $del405Res->statusCode(), 'Método não configurado retorna 405 Method Not Allowed');
assertTrue(str_contains((string) $del405Res->header('Allow'), 'GET'), '405 inclui header Allow');

// 404 para rota inexistente
assertSame(404, $engine->handle(Request::create('GET', '/api/v1/nao-existe'))->statusCode(), 'Rota inexistente retorna 404');

// Precedência estática (/api/v1/users/me vence {id}) + OAuth2 401/403/200
$staticNoAuth = $engine->handle(Request::create('GET', '/api/v1/users/me'));
assertSame(401, $staticNoAuth->statusCode(), 'Rota estática /api/v1/users/me tem precedência e exige OAuth2 (401)');
assertSame('Bearer realm="API"', $staticNoAuth->header('WWW-Authenticate'), '401 envia WWW-Authenticate: Bearer');

$oauthClientRes = $oauthService->createClient($devUser, 'App', 'profile:read other', 'client_credentials', '', true, '127.0.0.1');
$wrongScopeTokRes = $oauthService->issueClientCredentialsToken(Request::create('POST', '/oauth/token', bodyParams: [
    'grant_type' => 'client_credentials',
    'client_id' => $oauthClientRes['clientId'],
    'client_secret' => $oauthClientRes['plainSecret'],
    'scope' => 'other',
]));
$wrongScopeTok = (string) (json_decode($wrongScopeTokRes->body(), true)['access_token'] ?? '');
assertSame(
    403,
    $engine->handle(Request::create('GET', '/api/v1/users/me', headers: ['Authorization' => 'Bearer ' . $wrongScopeTok]))->statusCode(),
    'Token sem required_scope retorna 403 Forbidden'
);

$goodScopeTokRes = $oauthService->issueClientCredentialsToken(Request::create('POST', '/oauth/token', bodyParams: [
    'grant_type' => 'client_credentials',
    'client_id' => $oauthClientRes['clientId'],
    'client_secret' => $oauthClientRes['plainSecret'],
    'scope' => 'profile:read',
]));
$goodScopeTok = (string) (json_decode($goodScopeTokRes->body(), true)['access_token'] ?? '');
$staticOkRes = $engine->handle(Request::create('GET', '/api/v1/users/me', headers: ['Authorization' => 'Bearer ' . $goodScopeTok]));
assertSame(200, $staticOkRes->statusCode(), 'Rota estática protegida retorna 200 com Bearer token e escopo válidos');
assertSame('static', json_decode($staticOkRes->body(), true)['source'] ?? null, 'Executou rotina estática (não {id})');

// 5. Regeração automática de arquivo inline ausente em disco + Throwable -> 500 seguro
$activeDynRoutine = $endpointStore->findActiveRoutineByMethodId((int) $mDynGet['methodId']);
@unlink($tmpDir . '/' . $activeDynRoutine->scriptPath);
assertTrue(!is_file($tmpDir . '/' . $activeDynRoutine->scriptPath), 'Arquivo inline removido do disco para teste de regeração');
$regenRes = $engine->handle(Request::create('GET', '/api/v1/users/99'));
assertSame(200, $regenRes->statusCode(), 'EndpointExecutor regera automaticamente arquivo inline a partir de source_code');
assertTrue(is_file($tmpDir . '/' . $activeDynRoutine->scriptPath), 'Arquivo inline recriado em disco com sucesso');

$saveThrow = $endpointService->saveInlineRoutine($devUser, (int) $epDyn['endpointId'], (int) $mDynGet['methodId'], "<?php\nthrow new RuntimeException('Segredo interno SQL');\n", '127.0.0.1');
assertTrue($saveThrow['success'] && $saveThrow['version'] === 2, 'Salva versão v2 da rotina');
$throwRes = $engine->handle(Request::create('GET', '/api/v1/users/99'));
assertSame(500, $throwRes->statusCode(), 'Throwable na rotina retorna HTTP 500 JSON');
assertTrue(!str_contains($throwRes->body(), 'Segredo interno SQL'), 'Erro 500 em produção não vaza mensagem interna da exceção');

// Rollback para v1
$routinesList = $endpointService->listRoutines((int) $mDynGet['methodId']);
$v1Id = null;
foreach ($routinesList as $r) { if ($r->version === 1) $v1Id = $r->id; }
assertTrue($endpointService->activateRoutineVersion($devUser, (int) $epDyn['endpointId'], (int) $mDynGet['methodId'], (int) $v1Id, '127.0.0.1')['success'], 'Rollback ativa versão v1 novamente');
assertSame(200, $engine->handle(Request::create('GET', '/api/v1/users/99'))->statusCode(), 'Após rollback para v1 endpoint volta a retornar 200');

// Teste de script salvo com UTF-8 BOM + declare(strict_types=1) (não pode falhar na execução)
$bomCode = "\xEF\xBB\xBF<?php\ndeclare(strict_types=1);\nreturn ['bom_stripped' => true];\n";
$bomSaved = $endpointService->saveInlineRoutine($devUser, (int) $epDyn['endpointId'], (int) $mDynPut['methodId'], $bomCode, '127.0.0.1');
assertTrue($bomSaved['success'], 'Salva rotina inline com UTF-8 BOM removendo BOM em disco');
$bomExecRes = $engine->handle(Request::create('PUT', '/api/v1/users/99'));
assertSame(200, $bomExecRes->statusCode(), 'Rotina com UTF-8 BOM + declare(strict_types=1) executa com HTTP 200');

// CORS presente mesmo quando RateLimitMiddleware barra com HTTP 429
$always429Store = new class () implements RateLimitStoreInterface {
    public function consume(string $bucketKey, int $maxHits, int $windowSeconds): array
    {
        return ['allowed' => false, 'hits' => 99, 'remaining' => 0, 'retryAfter' => 30];
    }
    public function reset(string $bucketKey): void {}
};
$limitedEngineCtrl = new ApiEngineController($engine, new RateLimitMiddleware($always429Store, $logger, 'api_engine', 1, 60));
$res429 = $limitedEngineCtrl->handle(Request::create('GET', '/api/v1/users/99'));
assertTrue($res429 !== null && $res429->statusCode() === 429, 'ApiEngineController retorna 429 quando rate limit excedido');
assertSame('*', $res429?->header('Access-Control-Allow-Origin'), 'Resposta 429 da Engine REST inclui headers CORS');

// Logs de requisição gravados
assertTrue(count($endpointStore->requestLogs) >= 10, 'ApiEngineService registra chamadas em api_request_logs');

// 6. EndpointsView & RBAC (viewer leitura 200 / escrita 403)
$session = new Session(idleTimeoutSeconds: 1800, useNativeSession: false);
$session->start(false);
$csrf = new Csrf($session);
$layoutView = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf),
    sidebar: new Sidebar($security, $csrf),
    footer: new Footer($security, $csrf),
    alerts: new Alerts($security, $csrf),
);
$endpointsView = new EndpointsView($security, $csrf, $layoutView);

$makeProvider = static function (?User $user): AuthProviderInterface {
    return new readonly class ($user) implements AuthProviderInterface {
        public function __construct(private ?User $user) {}
        public function currentUser(): ?User { return $this->user; }
    };
};

$viewerCtrl = new EndpointsController($makeProvider($viewerUser), $endpointService, $dbService, $endpointsView, $session);
$viewerIndexRes = $viewerCtrl->index(Request::create('GET', '/admin/endpoints'));
assertSame(200, $viewerIndexRes->statusCode(), 'Viewer acessa listagem /admin/endpoints em modo somente leitura');
assertTrue(!str_contains($viewerIndexRes->body(), '+ Novo Endpoint'), 'EndpointsView oculta botão criar para viewer');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $viewerIndexRes->body()) !== 1, 'EndpointsView não contém JS/CSS inline');

$viewerRouter = new Router();
$viewerRouter->get('/admin/endpoints/create', $viewerCtrl->create(...), [new RoleMiddleware($makeProvider($viewerUser), [UserRole::Admin, UserRole::Developer])]);
assertSame(403, $viewerRouter->dispatch(Request::create('GET', '/admin/endpoints/create'))->statusCode(), 'Viewer recebe 403 ao tentar acessar /admin/endpoints/create');

$devCtrl = new EndpointsController($makeProvider($devUser), $endpointService, $dbService, $endpointsView, $session);
$devRoutineRes = $devCtrl->showRoutine(Request::create('GET', '/admin/endpoints/' . $epDyn['endpointId'] . '/methods/' . $mDynGet['methodId'] . '/routine'), ['id' => (string) $epDyn['endpointId'], 'methodId' => (string) $mDynGet['methodId']]);
assertSame(200, $devRoutineRes->statusCode(), 'Developer acessa tela de Editor Inline e Upload de Rotina PHP');
assertTrue(str_contains($devRoutineRes->body(), 'enctype="multipart/form-data"'), 'Tela de rotina contém formulário de upload .php');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $devRoutineRes->body()) !== 1, 'Tela de rotina não contém JS/CSS inline');

// Limpeza dos arquivos temporários do teste
foreach (glob($tmpDir . '/*') ?: [] as $tmpFile) {
    @unlink($tmpFile);
}
@rmdir($tmpDir);

echo sprintf("\nResumo Ciclo 6: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
