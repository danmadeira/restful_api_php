<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Controllers\AuthController;
use App\Core\Autoloader;
use App\Core\Csrf;
use App\Core\Database;
use App\Core\EnvLoader;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\AuthMiddleware;
use App\Middleware\CsrfMiddleware;
use App\Middleware\RateLimitMiddleware;
use App\Middleware\RoleMiddleware;
use App\Models\AuditLogRepository;
use App\Models\RateLimitStoreInterface;
use App\Models\User;
use App\Models\UserRepository;
use App\Models\UserRole;
use App\Services\AuthProviderInterface;
use App\Services\InstallService;
use App\Services\PasswordService;
use App\Views\Auth\AuthView;
use App\Views\Install\InstallView;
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

// 1. UserRole RBAC matrix
assertTrue(UserRole::Admin->canManageUsers(), 'Admin pode gerenciar usuários');
assertTrue(UserRole::Admin->canManageSettings(), 'Admin pode gerenciar configurações');
assertTrue(UserRole::Admin->canUseSqlExecutor(), 'Admin pode usar Mini Executor SQL');
assertTrue(UserRole::Admin->canUseApiTester(), 'Admin pode usar API Tester');

assertTrue(!UserRole::Developer->canManageUsers(), 'Developer não pode gerenciar usuários');
assertTrue(!UserRole::Developer->canManageSettings(), 'Developer não pode gerenciar configurações');
assertTrue(!UserRole::Developer->canUseSqlExecutor(), 'Developer não pode usar Mini Executor SQL');
assertTrue(UserRole::Developer->canManageEndpoints(), 'Developer pode gerenciar endpoints e rotinas');
assertTrue(UserRole::Developer->canManageDatabases(), 'Developer pode gerenciar bancos de dados');
assertTrue(UserRole::Developer->canManageOAuth(), 'Developer pode gerenciar OAuth2');
assertTrue(UserRole::Developer->canUseApiTester(), 'Developer pode usar API Tester');

assertTrue(!UserRole::Viewer->canManageEndpoints(), 'Viewer não pode editar endpoints');
assertTrue(!UserRole::Viewer->canManageDatabases(), 'Viewer não pode acessar bancos de dados');
assertTrue(!UserRole::Viewer->canManageOAuth(), 'Viewer não pode acessar OAuth2');
assertTrue(!UserRole::Viewer->canUseApiTester(), 'Viewer não tem acesso ao API Tester');

// 2. PasswordService
$passwordService = new PasswordService();
$hash = $passwordService->hash('SenhaForte#2026');
assertTrue($passwordService->verify('SenhaForte#2026', $hash), 'PasswordService valida senha correta');
assertTrue(!$passwordService->verify('SenhaErrada', $hash), 'PasswordService rejeita senha incorreta');
assertTrue($passwordService->validatePolicy('1234567') !== null, 'PasswordService rejeita senha com menos de 8 caracteres');
assertSame(null, $passwordService->validatePolicy('12345678'), 'PasswordService aceita senha com 8 caracteres');

// 3. InstallService (diagnóstico e parser de database/install.sql)
$config = AppConfig::fromEnv([], $basePath);
$envLoader = new EnvLoader();
$database = new Database($config);
$logger = new Logger(sys_get_temp_dir());
$installService = new InstallService(
    config: $config,
    envLoader: $envLoader,
    database: $database,
    userRepository: new UserRepository($database),
    passwordService: $passwordService,
    auditLogRepository: new AuditLogRepository($database),
    logger: $logger,
);

$sqlRaw = (string) file_get_contents($basePath . '/database/install.sql');
$statements = $installService->splitSqlStatements($sqlRaw);
assertTrue(count($statements) >= 16, 'InstallService divide database/install.sql em todas as instruções (12 tabelas + SETs + INSERT)');

$edgeStatements = $installService->splitSqlStatements(
    "-- comentário com ; ignorado\n"
    . "CREATE TABLE t (a VARCHAR(10) DEFAULT 'x;y'); /* bloco ; */ # linha ;\n"
    . "INSERT INTO t VALUES ('ok');"
);
assertSame(2, count($edgeStatements), 'InstallService preserva ponto-e-vírgula dentro de strings e ignora comentários');

$diagnostics = $installService->runDiagnostics();
assertTrue(count($diagnostics['checks']) === 8, 'InstallService executa as 8 verificações de ambiente');
assertTrue($diagnostics['checks'][0]['passed'] === true, 'Diagnóstico confirma PHP 8.4+');
assertTrue($diagnostics['checks'][1]['passed'] === true, 'Diagnóstico confirma extensões obrigatórias');

// 4. CsrfMiddleware
$session = new Session(idleTimeoutSeconds: 1800, useNativeSession: false);
$session->start(false);
$csrf = new Csrf($session);
$csrfMiddleware = new CsrfMiddleware($csrf);
$okHandler = static fn (Request $r): Response => Response::text('OK', 200);

$getRes = $csrfMiddleware(Request::create('GET', '/login'), $okHandler);
assertSame(200, $getRes->statusCode(), 'CsrfMiddleware libera GET sem token');

$postFailRes = $csrfMiddleware(Request::create('POST', '/login'), $okHandler);
assertSame(403, $postFailRes->statusCode(), 'CsrfMiddleware bloqueia POST sem token CSRF');

$validToken = $csrf->getToken();
$postOkRes = $csrfMiddleware(
    Request::create('POST', '/login', bodyParams: ['_csrf_token' => $validToken]),
    $okHandler
);
assertSame(200, $postOkRes->statusCode(), 'CsrfMiddleware permite POST com _csrf_token válido');

// 5. RateLimitMiddleware
$inMemoryStore = new class () implements RateLimitStoreInterface {
    /** @var array<string, int> */
    private array $hits = [];

    public function consume(string $bucketKey, int $maxHits, int $windowSeconds): array
    {
        $this->hits[$bucketKey] = ($this->hits[$bucketKey] ?? 0) + 1;
        $current = $this->hits[$bucketKey];

        return [
            'allowed' => $current <= $maxHits,
            'hits' => $current,
            'remaining' => max(0, $maxHits - $current),
            'retryAfter' => $windowSeconds,
        ];
    }

    public function reset(string $bucketKey): void
    {
        unset($this->hits[$bucketKey]);
    }
};

$rateLimiter = new RateLimitMiddleware($inMemoryStore, $logger, 'login', maxHits: 2, windowSeconds: 60);
$r1 = $rateLimiter(Request::create('POST', '/login', remoteAddr: '203.0.113.5'), $okHandler);
$r2 = $rateLimiter(Request::create('POST', '/login', remoteAddr: '203.0.113.5'), $okHandler);
$r3 = $rateLimiter(Request::create('POST', '/login', remoteAddr: '203.0.113.5'), $okHandler);

assertSame(200, $r1->statusCode(), 'RateLimitMiddleware permite tentativa 1/2');
assertSame('1', $r1->header('X-RateLimit-Remaining'), 'RateLimitMiddleware informa remaining=1');
assertSame(200, $r2->statusCode(), 'RateLimitMiddleware permite tentativa 2/2');
assertSame(429, $r3->statusCode(), 'RateLimitMiddleware bloqueia tentativa 3/2 com HTTP 429');
assertSame('60', $r3->header('Retry-After'), 'RateLimitMiddleware envia header Retry-After');

// 6. AuthMiddleware & RoleMiddleware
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

$guestAuthMw = new AuthMiddleware($makeProvider(null), $session);
$guestRes = $guestAuthMw(Request::create('GET', '/admin/dashboard'), $okHandler);
assertSame(302, $guestRes->statusCode(), 'AuthMiddleware redireciona visitante não autenticado');
assertSame('/login', $guestRes->header('Location'), 'AuthMiddleware redireciona para /login');

$adminUser = User::fromRow([
    'id' => 1,
    'name' => 'Admin <script>alert(1)</script>',
    'username' => 'admin',
    'email' => 'admin@example.com',
    'password_hash' => $hash,
    'role' => 'admin',
    'is_active' => 1,
]);
$developerUser = User::fromRow([
    'id' => 2,
    'name' => 'Dev User',
    'username' => 'dev',
    'email' => 'dev@example.com',
    'password_hash' => $hash,
    'role' => 'developer',
    'is_active' => 1,
]);
$viewerUser = User::fromRow([
    'id' => 3,
    'name' => 'Viewer User',
    'username' => 'viewer',
    'email' => 'viewer@example.com',
    'password_hash' => $hash,
    'role' => 'viewer',
    'is_active' => 1,
]);

$adminOnlyRoleMw = new RoleMiddleware($makeProvider($viewerUser), [UserRole::Admin]);
$roleDenied = $adminOnlyRoleMw(Request::create('GET', '/admin/users'), $okHandler);
assertSame(403, $roleDenied->statusCode(), 'RoleMiddleware bloqueia viewer em rota exclusiva de admin');

$adminAllowedRoleMw = new RoleMiddleware($makeProvider($adminUser), [UserRole::Admin]);
$roleAllowed = $adminAllowedRoleMw(Request::create('GET', '/admin/users'), $okHandler);
assertSame(200, $roleAllowed->statusCode(), 'RoleMiddleware permite admin em rota de admin');

// 7. Views (echo puro, escape XSS, zero JS/CSS inline, Sidebar RBAC, POST /logout)
$security = new Security();
$layoutView = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf),
    sidebar: new Sidebar($security, $csrf),
    footer: new Footer($security, $csrf),
    alerts: new Alerts($security, $csrf),
);

$authView = new AuthView($security, $csrf, $layoutView);
$installView = new InstallView($security, $csrf, $layoutView);

$loginHtml = $authView->renderLogin('"><script>xss()</script>', ['info' => 'Teste <b>ok</b>'], ['Erro <img src=x>']);
assertTrue(!str_contains($loginHtml, '<script>xss()'), 'AuthView escapa XSS em oldLogin');
assertTrue(!str_contains($loginHtml, '<b>ok</b>'), 'Alerts escapa XSS em flash messages');
assertTrue(!str_contains($loginHtml, '<img src=x>'), 'Alerts escapa XSS em lista de erros');
assertTrue(str_contains($loginHtml, 'name="_csrf_token"'), 'AuthView inclui campo oculto _csrf_token');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $loginHtml) !== 1, 'AuthView não contém atributos JS/CSS inline');

$adminPanelHtml = $authView->renderChangePassword($adminUser);
assertTrue(!str_contains($adminPanelHtml, '<script>alert(1)</script>'), 'Header escapa XSS no nome do usuário');
assertTrue(str_contains($adminPanelHtml, 'action="/logout"') && str_contains($adminPanelHtml, 'method="post"'), 'Header usa formulário POST /logout');
assertTrue(str_contains($adminPanelHtml, '/admin/users') && str_contains($adminPanelHtml, '/admin/settings'), 'Sidebar exibe Usuários e Configurações para admin');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $adminPanelHtml) !== 1, 'LayoutView do painel não contém atributos JS/CSS inline');

$devPanelHtml = $authView->renderChangePassword($developerUser);
assertTrue(str_contains($devPanelHtml, '/admin/databases') && str_contains($devPanelHtml, '/admin/oauth'), 'Sidebar exibe Bancos e OAuth2 para developer');
assertTrue(!str_contains($devPanelHtml, '/admin/users') && !str_contains($devPanelHtml, '/admin/settings'), 'Sidebar oculta Usuários e Configurações para developer');

$viewerPanelHtml = $authView->renderChangePassword($viewerUser);
assertTrue(str_contains($viewerPanelHtml, '/admin/endpoints'), 'Sidebar exibe Endpoints (leitura) para viewer');
assertTrue(!str_contains($viewerPanelHtml, '/admin/databases') && !str_contains($viewerPanelHtml, '/admin/oauth'), 'Sidebar oculta Bancos e OAuth2 para viewer');

$installHtml = $installView->renderInstall($diagnostics);
assertTrue(str_contains($installHtml, 'bin2hex(random_bytes(32))'), 'InstallView exibe comando de geração de APP_ENCRYPTION_KEY quando ausente');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $installHtml) !== 1, 'InstallView não contém atributos JS/CSS inline');

// 8. Cache-Control: no-store em respostas HTML e fluxo limpo de logout
$htmlSecured = $security->applyHeaders(Response::html('<h1>Painel</h1>'), isHttps: false);
assertSame(
    'no-store, no-cache, must-revalidate, private',
    $htmlSecured->header('Cache-Control'),
    'Security aplica Cache-Control: no-store em respostas HTML do painel'
);
assertSame('no-cache', $htmlSecured->header('Pragma'), 'Security aplica Pragma: no-cache em respostas HTML');

$jsonSecured = $security->applyHeaders(Response::json(['ok' => true]), isHttps: false);
assertSame(null, $jsonSecured->header('Cache-Control'), 'Security não força Cache-Control de painel em respostas JSON');

$authService = new \App\Services\AuthService(
    session: $session,
    csrf: $csrf,
    userRepository: new UserRepository($database),
    passwordService: $passwordService,
    auditLogRepository: new AuditLogRepository($database),
    logger: $logger,
);
$authController = new AuthController(
    authService: $authService,
    installService: $installService,
    authView: $authView,
    session: $session,
    rateLimitStore: $inMemoryStore,
);
$logoutRes = $authController->logout(Request::create('POST', '/logout'));
assertSame(302, $logoutRes->statusCode(), 'AuthController::logout redireciona após encerrar sessão');
assertSame('/login?logged_out=1', $logoutRes->header('Location'), 'AuthController::logout redireciona para /login?logged_out=1 sem reabrir sessão');

echo sprintf("\nResumo Ciclo 2: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
