<?php

declare(strict_types=1);

use App\Core\Autoloader;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Security;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use App\Services\ApiEngineService;
use App\Services\DatabaseConnectionService;
use App\Services\EndpointExecutor;
use App\Services\OAuth2Service;
use App\Services\PhpRoutineValidator;
use App\Services\UploadService;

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

$tmpDir = sys_get_temp_dir() . '/api_builder_c8_' . bin2hex(random_bytes(5));
mkdir($tmpDir, 0750, true);

$security = new Security();
$logger = new Logger($tmpDir);

// 1. A03 — Hardening do PhpRoutineValidator contra bypass via `use function`
$validator = new PhpRoutineValidator();
assertTrue(
    !$validator->validate("<?php\nuse function exec as run;\nreturn run('id');\n")['valid'],
    'OWASP A03: PhpRoutineValidator bloqueia alias via `use function exec as run`'
);
assertTrue(
    !$validator->validate("<?php\nuse function \\shell_exec;\nreturn shell_exec('id');\n")['valid'],
    'OWASP A03: PhpRoutineValidator bloqueia `use function \\shell_exec`'
);
assertTrue(
    !$validator->validate("<?php\nuse function \\{strlen, system};\nreturn ['ok' => true];\n")['valid'],
    'OWASP A03: PhpRoutineValidator bloqueia importação agrupada contendo função proibida'
);
assertTrue(
    !$validator->validate("<?php\nuse \\{function exec as run};\nreturn run('id');\n")['valid'],
    'OWASP A03: PhpRoutineValidator bloqueia group-use com `function` interno (`use \\{function exec as run}`)'
);
assertTrue(
    $validator->validate("<?php\nuse function array_map as mapFn;\nreturn mapFn('strtoupper', ['a']);\n")['valid'],
    'OWASP A03: PhpRoutineValidator permite `use function` de funções seguras'
);

// 2. A03 / Defesa em Profundidade — Revalidação em runtime no EndpointExecutor
$lenientValidator = new PhpRoutineValidator(['eval']);
$uploadServiceLenient = new UploadService($tmpDir, $lenientValidator, $security, maxUploadKb: 64);
$scriptRelative = $uploadServiceLenient->writeManagedInlineScript(
    methodId: 77,
    version: 1,
    sourceCode: "<?php\nreturn ['ok' => strlen('abc')];\n",
);
assertTrue($scriptRelative !== null, 'Script de teste gravado em storage/scripts temporário');

// Política endurecida posteriormente pelo admin (bloqueando strlen)
$strictValidator = new PhpRoutineValidator(['exec', 'strlen']);
$uploadServiceStrict = new UploadService($tmpDir, $strictValidator, $security, maxUploadKb: 64);
$executorStrict = new EndpointExecutor($uploadServiceStrict, $strictValidator, $logger, timeoutSeconds: 5, exposeDebugErrors: false);

$method = new ApiEndpointMethod(77, 1, 'GET', null, false, null, null, 'inline_code', true, '2026-01-01', '2026-01-01');
$routine = new ApiRoutine(1, 77, 1, "<?php\nreturn ['ok' => strlen('abc')];\n", $scriptRelative, true, 1, '2026-01-01');

$blockedExecRes = $executorStrict->execute($method, $routine, Request::create('GET', '/api/v1/test'), [], null, null);
assertSame(403, $blockedExecRes->statusCode(), 'OWASP A03: EndpointExecutor revalida política em runtime e bloqueia script com 403');
assertTrue(
    str_contains($blockedExecRes->body(), 'routine_blocked_by_policy'),
    'OWASP A03: EndpointExecutor retorna código JSON routine_blocked_by_policy'
);

$executorAllow = new EndpointExecutor($uploadServiceLenient, $lenientValidator, $logger, timeoutSeconds: 5, exposeDebugErrors: false);
$allowedExecRes = $executorAllow->execute($method, $routine, Request::create('GET', '/api/v1/test'), [], null, null);
assertSame(200, $allowedExecRes->statusCode(), 'EndpointExecutor executa normalmente quando script respeita a política vigente');

// 3. A01 / A03 / A05 — Response redirect CRLF / open-redirect e Headers HTTP de Segurança
$crlfRedirect = Response::redirect("/admin/dashboard\r\nSet-Cookie: evil=1");
assertSame('/admin/dashboardSet-Cookie: evil=1', $crlfRedirect->header('Location'), 'OWASP A03: Response::redirect remove quebras CRLF');

$protoRelRedirect = Response::redirect('//evil.example.com/phish');
assertSame('/', $protoRelRedirect->header('Location'), 'OWASP A01: Response::redirect bloqueia open redirect protocol-relative (//...)');

$backslashRedirect = Response::redirect('/\\evil.example.com/phish');
assertSame('/', $backslashRedirect->header('Location'), 'OWASP A01: Response::redirect bloqueia open redirect via barra invertida (/\\...)');

$lowerCspAttempt = Response::html('<h1>ok</h1>')->withHeader('x-frame-options', 'ALLOWALL');
$hardenedRes = $security->applyHeaders($lowerCspAttempt, false);
assertSame('DENY', $hardenedRes->header('X-Frame-Options'), 'OWASP A05: Security::applyHeaders sobrescreve header de segurança em minúsculas (case-insensitive)');
assertSame(1, count(array_filter(array_keys($hardenedRes->headers()), static fn (string $k): bool => strtolower($k) === 'x-frame-options')), 'Response::withHeaders não duplica headers com capitalização diferente');

$secHeadersHttp = $security->buildHeaders(isHttps: false);
assertSame('nosniff', $secHeadersHttp['X-Content-Type-Options'] ?? null, 'OWASP A05: X-Content-Type-Options nosniff');
assertSame('DENY', $secHeadersHttp['X-Frame-Options'] ?? null, 'OWASP A05: X-Frame-Options DENY');
assertSame('none', $secHeadersHttp['X-Permitted-Cross-Domain-Policies'] ?? null, 'OWASP A05: X-Permitted-Cross-Domain-Policies none');
assertTrue(
    !str_contains($secHeadersHttp['Content-Security-Policy'] ?? '', 'unsafe-inline'),
    'OWASP A05: CSP estrito sem unsafe-inline'
);
assertTrue(!isset($secHeadersHttp['Strict-Transport-Security']), 'OWASP A05: HSTS omitido em HTTP');

$secHeadersHttps = $security->buildHeaders(isHttps: true);
assertTrue(isset($secHeadersHttps['Strict-Transport-Security']), 'OWASP A05: HSTS ativo em HTTPS');

$htmlRes = $security->applyHeaders(Response::html('<h1>ok</h1>'), false);
assertTrue(
    str_contains($htmlRes->header('Cache-Control') ?? '', 'no-store'),
    'OWASP A05: Páginas HTML recebem Cache-Control: no-store'
);

// 4. CORS Vary: Origin quando origem específica
$corsSpecific = new ApiEngineService(
    store: new class () implements \App\Models\EndpointStoreInterface {
        public function findAllEndpoints(): array { return []; }
        public function findAllActiveEndpoints(): array { return []; }
        public function findEndpointById(int $id): ?ApiEndpoint { return null; }
        public function existsEndpointByPath(string $path, ?int $excludeId = null): bool { return false; }
        public function createEndpoint(string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): int { return 0; }
        public function updateEndpoint(int $id, string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): void {}
        public function setEndpointActive(int $id, bool $isActive): void {}
        public function deleteEndpoint(int $id): void {}
        public function findMethodsByEndpointId(int $endpointId): array { return []; }
        public function findAllActiveMethods(): array { return []; }
        public function findMethodById(int $methodId): ?ApiEndpointMethod { return null; }
        public function existsMethod(int $endpointId, string $httpMethod, ?int $excludeMethodId = null): bool { return false; }
        public function createMethod(int $endpointId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): int { return 0; }
        public function updateMethod(int $methodId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): void {}
        public function setMethodRoutineType(int $methodId, string $routineType): void {}
        public function deleteMethod(int $methodId): void {}
        public function findRoutinesByMethodId(int $methodId): array { return []; }
        public function findActiveRoutineByMethodId(int $methodId): ?ApiRoutine { return null; }
        public function findRoutineById(int $routineId): ?ApiRoutine { return null; }
        public function getNextRoutineVersion(int $methodId): int { return 1; }
        public function createRoutineVersion(int $methodId, int $version, ?string $sourceCode, ?string $scriptPath, ?int $createdBy): int { return 0; }
        public function activateRoutineVersion(int $methodId, int $routineId): bool { return false; }
        public function recordApiRequestLog(?int $endpointId, string $path, string $httpMethod, string $ipAddress, int $httpStatus, int $durationMs, ?int $oauthClientId): void {}
    },
    executor: $executorStrict,
    oauthService: new OAuth2Service(
        store: new class () implements \App\Models\OAuthStoreInterface {
            public function findAllClientsWithTokenCount(): array { return []; }
            public function findClientById(int $id): ?\App\Models\OAuthClient { return null; }
            public function findClientByClientId(string $clientId): ?\App\Models\OAuthClient { return null; }
            public function existsClientByName(string $name, ?int $excludeId = null): bool { return false; }
            public function createClient(string $clientId, string $clientSecretHash, string $name, string $scopes, string $grantTypes, ?string $redirectUri, bool $isActive): int { return 0; }
            public function updateClient(int $id, string $name, string $scopes, string $grantTypes, ?string $redirectUri, bool $isActive): void {}
            public function updateClientSecretHash(int $id, string $clientSecretHash): void {}
            public function setClientActive(int $id, bool $isActive): void {}
            public function deleteClient(int $id): void {}
            public function createAccessToken(string $tokenHash, int $oauthClientId, string $scopes, string $expiresAtUtc): int { return 0; }
            public function findAccessTokenByHash(string $tokenHash): ?\App\Models\OAuthAccessToken { return null; }
            public function findRecentTokens(int $limit = 50): array { return []; }
            public function revokeTokenById(int $tokenId): bool { return false; }
            public function revokeAllTokensForClient(int $oauthClientId): int { return 0; }
            public function purgeExpiredAndRevokedTokens(): int { return 0; }
        },
        passwordService: new \App\Services\PasswordService(),
        auditLog: new class () implements \App\Models\AuditRecorderInterface {
            public function record(?int $userId, string $action, string $entityType, ?string $entityId, array $details, string $ipAddress): void {}
        },
        logger: $logger,
    ),
    databaseConnectionService: new DatabaseConnectionService(
        store: new class () implements \App\Models\ApiDatabaseStoreInterface {
            public function findAllWithUsageCount(): array { return []; }
            public function findById(int $id): ?\App\Models\ApiDatabase { return null; }
            public function existsByName(string $name, ?int $excludeId = null): bool { return false; }
            public function create(string $name, string $host, int $port, string $databaseName, string $username, string $passwordEncrypted, string $charset, bool $isActive): int { return 0; }
            public function update(int $id, string $name, string $host, int $port, string $databaseName, string $username, ?string $passwordEncrypted, string $charset, bool $isActive): void {}
            public function setActive(int $id, bool $isActive): void {}
            public function countUsage(int $id): int { return 0; }
            public function delete(int $id): void {}
        },
        connector: new class () implements \App\Services\DatabaseConnectorInterface {
            public function createConnection(string $host, int $port, string $databaseName, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5, bool $forceUtc = false): PDO { throw new RuntimeException('unused'); }
            public function createServerConnection(string $host, int $port, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5): PDO { throw new RuntimeException('unused'); }
        },
        crypto: null,
        security: $security,
        auditLog: new class () implements \App\Models\AuditRecorderInterface {
            public function record(?int $userId, string $action, string $entityType, ?string $entityId, array $details, string $ipAddress): void {}
        },
        logger: $logger,
        config: \App\Config\AppConfig::fromEnv([], $basePath),
    ),
    logger: $logger,
    corsAllowedOrigins: 'https://portal.exemplo.com',
);
$corsRes = $corsSpecific->applyCorsHeaders(Response::json(['ok' => true]));
assertSame('https://portal.exemplo.com', $corsRes->header('Access-Control-Allow-Origin'), 'CORS aplica origem específica configurada');
assertSame('Origin', $corsRes->header('Vary'), 'CORS inclui Vary: Origin quando origem não é wildcard');

// 5. Auditoria Estática de Segurança (Código-fonte, Views, JS, .htaccess e .gitignore)
$appIterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($basePath . '/app'));
$dangerousCallFound = false;
$interpolatedSqlFound = false;
foreach ($appIterator as $file) {
    if (!$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }
    $path = $file->getPathname();
    $code = (string) file_get_contents($path);

    // Zero eval(), unserialize(), shell_exec(), passthru(), proc_open(), system() em app/
    if (preg_match('/(?<![a-zA-Z0-9_>])\b(eval|unserialize|shell_exec|passthru|proc_open|popen|system)\s*\(/i', $code) === 1) {
        $dangerousCallFound = true;
        echo "  [WARN] Chamada perigosa encontrada em {$path}\n";
    }

    // Repositórios em app/Models/ não devem interpolar variáveis diretamente em query()/exec()
    if (str_contains($path, '/app/Models/') && preg_match('/->(query|exec)\s*\(\s*"[^"]*\$[a-zA-Z_]/', $code) === 1) {
        $interpolatedSqlFound = true;
        echo "  [WARN] SQL interpolado em {$path}\n";
    }
}
assertTrue(!$dangerousCallFound, 'Auditoria Estática: zero chamadas eval/unserialize/shell_exec/system em app/');
assertTrue(!$interpolatedSqlFound, 'Auditoria Estática: zero SQL interpolado em app/Models/');

// Todos os formulários POST nas Views devem conter echoCsrfField()
$viewsIterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($basePath . '/app/Views'));
$missingCsrfView = false;
foreach ($viewsIterator as $file) {
    if (!$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }
    $code = (string) file_get_contents($file->getPathname());
    $postForms = preg_match_all('/method="post"/i', $code);
    $csrfCalls = preg_match_all('/echoCsrfField\s*\(\)/', $code);
    if ($postForms > 0 && $csrfCalls < $postForms) {
        $missingCsrfView = true;
        echo "  [WARN] View com form POST sem echoCsrfField(): {$file->getPathname()} ({$csrfCalls}/{$postForms})\n";
    }
}
assertTrue(!$missingCsrfView, 'OWASP A07: todos os formulários POST em app/Views/ emitem campo CSRF');

// Zero innerHTML ou document.write em app.js (prevenção DOM XSS)
$appJs = (string) file_get_contents($basePath . '/public_html/assets/js/app.js');
assertTrue(!str_contains($appJs, 'innerHTML'), 'OWASP A03 (DOM XSS): app.js não utiliza innerHTML');
assertTrue(!str_contains($appJs, 'document.write'), 'OWASP A03 (DOM XSS): app.js não utiliza document.write');
assertTrue(str_contains($appJs, "credentials: 'omit'"), 'API Tester envia fetch() stateless (credentials: omit)');

// .htaccess, .gitignore e router.php
$htaccess = (string) file_get_contents($basePath . '/public_html/.htaccess');
assertTrue(str_contains($htaccess, 'Options -Indexes'), 'Hardening Apache: Options -Indexes presente');
assertTrue(str_contains($htaccess, 'HTTP_AUTHORIZATION'), 'Hardening Apache: repasse de HTTP_AUTHORIZATION presente');
assertTrue(str_contains($htaccess, 'Require all denied'), 'Hardening Apache: bloqueio de arquivos ocultos e sensíveis presente');

$gitignore = (string) file_get_contents($basePath . '/.gitignore');
assertTrue(str_contains($gitignore, '.env'), 'Segurança Git: .env ignorado no .gitignore');
assertTrue(str_contains($gitignore, 'storage/installed.lock'), 'Segurança Git: storage/installed.lock ignorado');
assertTrue(str_contains($gitignore, 'storage/scripts/*'), 'Segurança Git: storage/scripts/* ignorado');

$routerPhp = (string) file_get_contents($basePath . '/router.php');
assertTrue(str_contains($routerPhp, '$hasHiddenSegment'), 'router.php bloqueia segmentos ocultos (dotfiles)');
assertTrue(str_contains($routerPhp, "!== 'php'"), 'router.php impede execução direta de arquivos .php estáticos');

$indexPhp = (string) file_get_contents($basePath . '/public_html/index.php');
assertTrue(
    str_contains($indexPhp, "\$config->isProduction()\n                ? ['status' => 'ok']"),
    'OWASP A05: /api/health oculta php_version e detalhes internos em produção'
);

// Limpeza
foreach (glob($tmpDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpDir);

echo "\nResumo Ciclo 8 (OWASP & Hardening): {$passed} passaram, {$failed} falharam.\n";
exit($failed > 0 ? 1 : 0);
