<?php

declare(strict_types=1);

/**
 * Suíte de testes CLI — Suporte a Subcaminho de URL (ex.: http://localhost/caminho)
 */

$basePath = dirname(__DIR__);
require_once $basePath . '/app/Core/Autoloader.php';

$autoloader = new App\Core\Autoloader($basePath . '/app', 'App\\');
$autoloader->register();

use App\Config\AppConfig;
use App\Core\Csrf;
use App\Core\Request;
use App\Core\Response;
use App\Core\Security;
use App\Core\Session;
use App\Models\ApiDatabase;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\User;
use App\Models\UserRole;
use App\Views\Auth\AuthView;
use App\Views\Dashboard\DashboardView;
use App\Views\Databases\DatabasesView;
use App\Views\Databases\SqlExecutorView;
use App\Views\Endpoints\EndpointsView;
use App\Views\Install\InstallView;
use App\Views\Layout\Alerts;
use App\Views\Layout\Footer;
use App\Views\Layout\Header;
use App\Views\Layout\LayoutView;
use App\Views\Layout\Sidebar;
use App\Views\Logs\LogsView;
use App\Views\OAuth\OAuthView;
use App\Views\Settings\DocsView;
use App\Views\Settings\SettingsView;
use App\Views\Users\UsersView;

$passed = 0;
$failed = 0;

$assert = static function (bool $condition, string $label) use (&$passed, &$failed): void {
    if ($condition) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
};

// ---------------------------------------------------------------------------
// 1. AppConfig::baseUrlPath()
// ---------------------------------------------------------------------------
$cfgRoot = AppConfig::fromEnv(['APP_URL' => 'http://localhost:8000'], $basePath);
$assert($cfgRoot->baseUrlPath() === '', 'AppConfig: URL na raiz sem barra retorna vazio');

$cfgRootSlash = AppConfig::fromEnv(['APP_URL' => 'http://localhost/'], $basePath);
$assert($cfgRootSlash->baseUrlPath() === '', 'AppConfig: URL na raiz com barra retorna vazio');

$cfgSub = AppConfig::fromEnv(['APP_URL' => 'http://localhost/caminho'], $basePath);
$assert($cfgSub->baseUrlPath() === '/caminho', 'AppConfig: URL com subcaminho simples retorna /caminho');

$cfgSubSlash = AppConfig::fromEnv(['APP_URL' => 'http://localhost/caminho/'], $basePath);
$assert($cfgSubSlash->baseUrlPath() === '/caminho', 'AppConfig: URL com barra final normaliza para /caminho');

$cfgNested = AppConfig::fromEnv(['APP_URL' => 'https://exemplo.com/projetos//api-builder/'], $basePath);
$assert($cfgNested->baseUrlPath() === '/projetos/api-builder', 'AppConfig: URL com subcaminho aninhado normaliza corretamente');

// ---------------------------------------------------------------------------
// 2. Request::create() com basePath e detectBasePathFromScriptName()
// ---------------------------------------------------------------------------
$reqRootSub = Request::create('GET', '/caminho', basePath: '/caminho');
$assert($reqRootSub->path === '/', 'Request: /caminho com base /caminho resolve para /');
$assert($reqRootSub->basePath === '/caminho', 'Request: armazena basePath normalizado');

$reqRootSubSlash = Request::create('GET', '/caminho/', basePath: '/caminho/');
$assert($reqRootSubSlash->path === '/', 'Request: /caminho/ com base /caminho/ resolve para /');

$reqInstall = Request::create('GET', '/caminho/install', basePath: '/caminho');
$assert($reqInstall->path === '/install', 'Request: /caminho/install resolve para /install');

$reqApi = Request::create('POST', '/caminho/api/v1/clients/42?active=1', bodyParams: ['_method' => 'DELETE'], basePath: '/caminho');
$assert($reqApi->path === '/api/v1/clients/42', 'Request: /caminho/api/v1/clients/42 resolve para /api/v1/clients/42');
$assert($reqApi->expectsJson() === true, 'Request: rota /caminho/api/... ativa expectsJson()');
$assert($reqApi->method === 'POST', 'Request: bloqueia _method override em /caminho/api/...');

$reqOAuth = Request::create('POST', '/caminho/oauth/token', bodyParams: ['_method' => 'PUT'], basePath: '/caminho');
$assert($reqOAuth->path === '/oauth/token', 'Request: /caminho/oauth/token resolve para /oauth/token');
$assert($reqOAuth->expectsJson() === true, 'Request: rota /caminho/oauth/token ativa expectsJson()');
$assert($reqOAuth->method === 'POST', 'Request: bloqueia _method override em /caminho/oauth/...');

$reqSimilarPrefix = Request::create('GET', '/caminho-outro/install', basePath: '/caminho');
$assert($reqSimilarPrefix->path === '/caminho-outro/install', 'Request: não remove prefixo parcial (/caminho-outro)');

$assert(Request::detectBasePathFromScriptName(['SCRIPT_NAME' => '/index.php']) === '', 'detectBasePathFromScriptName: /index.php -> vazio');
$assert(Request::detectBasePathFromScriptName(['SCRIPT_NAME' => '/caminho/index.php']) === '/caminho', 'detectBasePathFromScriptName: /caminho/index.php -> /caminho');
$assert(Request::detectBasePathFromScriptName(['SCRIPT_NAME' => '/a/b/index.php']) === '/a/b', 'detectBasePathFromScriptName: /a/b/index.php -> /a/b');
$assert(Request::detectBasePathFromScriptName(['SCRIPT_NAME' => '/admin/dashboard']) === '', 'detectBasePathFromScriptName: ignora SCRIPT_NAME sem /index.php (php -S)');

// ---------------------------------------------------------------------------
// 3. Response::withBasePathPrefix()
// ---------------------------------------------------------------------------
$r1 = Response::redirect('/install', 302)->withBasePathPrefix('/caminho');
$assert($r1->header('Location') === '/caminho/install', 'Response: redirect /install recebe prefixo /caminho/install');

$r2 = Response::redirect('/', 302)->withBasePathPrefix('/caminho');
$assert($r2->header('Location') === '/caminho/', 'Response: redirect / recebe prefixo /caminho/');

$r3 = Response::redirect('/admin/dashboard', 302)->withBasePathPrefix('/caminho')->withBasePathPrefix('/caminho');
$assert($r3->header('Location') === '/caminho/admin/dashboard', 'Response: chamadas repetidas de withBasePathPrefix() são idempotentes');

$r3b = Response::redirect('/admin/dashboard', 302)->withBasePathPrefix('/admin');
$assert($r3b->header('Location') === '/admin/admin/dashboard', 'Response: subcaminho /admin prefixa rota interna /admin/dashboard sem colisão');

$r3c = Response::redirect('/install', 302)->withBasePathPrefix('/install');
$assert($r3c->header('Location') === '/install/install', 'Response: subcaminho /install prefixa rota interna /install sem loop');

$r3d = Response::redirect('/admin/dashboard', 302)->withBasePathPrefix('/caminho')->withHeader('X-Test', '1')->withBasePathPrefix('/caminho');
$assert($r3d->header('Location') === '/caminho/admin/dashboard', 'Response: mantém idempotência após withHeader() de outros cabeçalhos');

$r4 = Response::redirect('https://externo.exemplo/cb', 302)->withBasePathPrefix('/caminho');
$assert($r4->header('Location') === 'https://externo.exemplo/cb', 'Response: mantém URL externa intacta');

$r5 = Response::redirect('/login', 302)->withBasePathPrefix('');
$assert($r5->header('Location') === '/login', 'Response: basePath vazio mantém /login intacto');

$r6 = Response::html('<p>ok</p>', 200)->withBasePathPrefix('/caminho');
$assert($r6->header('Location') === null, 'Response: resposta sem Location não é alterada');

// ---------------------------------------------------------------------------
// 4. Views com subcaminho (/caminho) e na raiz ('')
// ---------------------------------------------------------------------------
$security = new Security();
$session = new Session(useNativeSession: false, cookiePath: '/caminho');
$session->start(false);
$csrf = new Csrf($session);

$layoutSub = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf, '/caminho'),
    sidebar: new Sidebar($security, $csrf, '/caminho'),
    footer: new Footer($security, $csrf, '/caminho'),
    alerts: new Alerts($security, $csrf, '/caminho'),
    appName: 'API Builder',
    baseUrlPath: '/caminho',
);

$adminUser = new User(
    id: 1,
    name: 'Admin Teste',
    username: 'admin',
    email: 'admin@exemplo.com',
    passwordHash: 'hash',
    role: UserRole::Admin,
    isActive: true,
    createdAt: '2026-01-01 00:00:00',
    updatedAt: '2026-01-01 00:00:00',
);

$installHtml = (new InstallView($security, $csrf, $layoutSub))->renderInstall([
    'canInstall' => true,
    'checks' => [],
    'envExists' => true,
    'encryptionKeyValid' => true,
    'dbConnected' => true,
]);
$assert(str_contains($installHtml, '<meta name="app-base-path" content="/caminho">'), 'InstallView: inclui meta app-base-path=/caminho');
$assert(str_contains($installHtml, 'href="/caminho/assets/css/app.css"'), 'InstallView: CSS prefixado com /caminho');
$assert(str_contains($installHtml, 'src="/caminho/assets/js/app.js"'), 'InstallView: JS prefixado com /caminho');
$assert(str_contains($installHtml, 'action="/caminho/install"'), 'InstallView: form action prefixado com /caminho/install');

$loginHtml = (new AuthView($security, $csrf, $layoutSub))->renderLogin();
$assert(str_contains($loginHtml, 'action="/caminho/login"'), 'AuthView: form de login usa /caminho/login');

$dashHtml = (new DashboardView($security, $csrf, $layoutSub))->renderDashboard($adminUser, [
    'active_endpoints' => 1,
    'active_methods' => 1,
    'active_oauth_clients' => 1,
    'active_databases' => 1,
    'active_users' => 1,
    'requests_24h_total' => 0,
    'requests_24h_success' => 0,
    'requests_24h_error' => 0,
]);
$assert(str_contains($dashHtml, 'href="/caminho/admin/dashboard"'), 'Sidebar: link Dashboard usa /caminho/admin/dashboard');
$assert(str_contains($dashHtml, 'action="/caminho/logout"'), 'Header: form logout usa /caminho/logout');
$assert(str_contains($dashHtml, 'href="/caminho/admin/profile/password"'), 'Header: link alterar senha usa /caminho/admin/profile/password');
$assert(str_contains($dashHtml, 'href="/caminho/admin/endpoints"'), 'DashboardView: atalho endpoints usa /caminho/admin/endpoints');

$ep = new ApiEndpoint(
    id: 10,
    path: '/api/v1/ping',
    description: 'Ping',
    apiDatabaseId: null,
    isActive: true,
    createdAt: '2026-01-01',
    updatedAt: '2026-01-01',
    databaseName: null,
    methodCount: 1,
);
$method = new ApiEndpointMethod(
    id: 20,
    endpointId: 10,
    httpMethod: 'GET',
    apiDatabaseId: null,
    requiresOAuth: false,
    requiredScope: null,
    defaultHeadersJson: null,
    routineType: 'inline_code',
    isActive: true,
    createdAt: '2026-01-01',
    updatedAt: '2026-01-01',
    databaseName: null,
    activeRoutineVersion: 1,
);
$routineHtml = (new EndpointsView($security, $csrf, $layoutSub))->renderRoutine($adminUser, $ep, $method, null, []);
$assert(str_contains($routineHtml, 'action="/caminho/admin/endpoints/10/methods/20/routine/inline"'), 'EndpointsView: form inline prefixado');
$assert(str_contains($routineHtml, 'data-route-path="/api/v1/ping"'), 'EndpointsView: data-route-path permanece lógico (/api/...)');
$assert(str_contains($routineHtml, 'URL: /caminho/api/v1/ping'), 'EndpointsView: preview do API Tester exibe /caminho/api/v1/ping');

$dbObj = new ApiDatabase(
    id: 5,
    name: 'CRM',
    host: '127.0.0.1',
    port: 3306,
    databaseName: 'crm_db',
    username: 'crm_user',
    passwordEncrypted: 'enc',
    charset: 'utf8mb4',
    isActive: true,
    createdAt: '2026-01-01',
    updatedAt: '2026-01-01',
    usageCount: 0,
);
$sqlHtml = (new SqlExecutorView($security, $csrf, $layoutSub))->render($adminUser, $dbObj, 'SELECT 1');
$assert(str_contains($sqlHtml, 'action="/caminho/admin/databases/5/sql"'), 'SqlExecutorView: form action prefixado');
$assert(str_contains($sqlHtml, 'href="/caminho/admin/databases"'), 'SqlExecutorView: link voltar prefixado');

$dbIndexHtml = (new DatabasesView($security, $csrf, $layoutSub))->renderIndex($adminUser, [$dbObj]);
$assert(str_contains($dbIndexHtml, 'href="/caminho/admin/databases/create"'), 'DatabasesView: botão nova conexão prefixado');

$usersHtml = (new UsersView($security, $csrf, $layoutSub))->renderIndex($adminUser, [$adminUser]);
$assert(str_contains($usersHtml, 'href="/caminho/admin/users/create"'), 'UsersView: botão novo usuário prefixado');

$oauthHtml = (new OAuthView($security, $csrf, $layoutSub, 'http://localhost/caminho'))->renderIndex($adminUser, [], []);
$assert(str_contains($oauthHtml, 'href="/caminho/admin/oauth/create"'), 'OAuthView: botão nova conta prefixado');

$logsHtml = (new LogsView($security, $csrf, $layoutSub))->renderIndex($adminUser, 'requests', 30, [
    'items' => [],
    'total' => 0,
    'page' => 1,
    'per_page' => 25,
    'total_pages' => 1,
    'filters' => ['path' => '', 'http_method' => '', 'status' => '', 'client_id' => '', 'date_from' => '', 'date_to' => ''],
]);
$assert(str_contains($logsHtml, 'href="/caminho/admin/logs?tab=requests"'), 'LogsView: aba de logs prefixada');
$assert(str_contains($logsHtml, 'action="/caminho/admin/logs/purge"'), 'LogsView: form expurgo prefixado');

$settingsHtml = (new SettingsView($security, $csrf, $layoutSub))->renderIndex($adminUser, []);
$assert(str_contains($settingsHtml, 'action="/caminho/admin/settings"'), 'SettingsView: form configurações prefixado');

$docsHtml = (new DocsView($security, $csrf, $layoutSub))->renderIndex(
    $adminUser,
    'http://localhost/caminho',
    [],
    ['origins' => '*', 'methods' => 'GET', 'headers' => 'Authorization'],
    60,
    3600
);
$assert(str_contains($docsHtml, 'http://localhost/caminho/oauth/token'), 'DocsView: exemplo curl OAuth2 inclui /caminho/oauth/token');
$assert(str_contains($docsHtml, 'href="/caminho/admin/endpoints"'), 'DocsView: link interno prefixado com /caminho');

// Subcaminhos que coincidem com prefixos internos (/admin, /api, /install, /assets)
$layoutAdminSub = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf, '/admin'),
    sidebar: new Sidebar($security, $csrf, '/admin'),
    footer: new Footer($security, $csrf, '/admin'),
    alerts: new Alerts($security, $csrf, '/admin'),
    appName: 'API Builder',
    baseUrlPath: '/admin',
);
$adminSubDashHtml = (new DashboardView($security, $csrf, $layoutAdminSub))->renderDashboard($adminUser, [
    'active_endpoints' => 0,
    'active_methods' => 0,
    'active_oauth_clients' => 0,
    'active_databases' => 0,
    'active_users' => 1,
    'requests_24h_total' => 0,
    'requests_24h_success' => 0,
    'requests_24h_error' => 0,
]);
$assert(str_contains($adminSubDashHtml, 'href="/admin/admin/dashboard"'), 'Colisão /admin: link Dashboard gera /admin/admin/dashboard');
$assert(str_contains($adminSubDashHtml, 'href="/admin/assets/css/app.css"'), 'Colisão /admin: CSS gera /admin/assets/css/app.css');

$layoutApiSub = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf, '/api'),
    sidebar: new Sidebar($security, $csrf, '/api'),
    footer: new Footer($security, $csrf, '/api'),
    alerts: new Alerts($security, $csrf, '/api'),
    appName: 'API Builder',
    baseUrlPath: '/api',
);
$apiSubRoutineHtml = (new EndpointsView($security, $csrf, $layoutApiSub))->renderRoutine($adminUser, $ep, $method, null, []);
$assert(str_contains($apiSubRoutineHtml, 'URL: /api/api/v1/ping'), 'Colisão /api: preview do API Tester gera /api/api/v1/ping');
$assert(str_contains($apiSubRoutineHtml, 'data-route-path="/api/v1/ping"'), 'Colisão /api: data-route-path permanece /api/v1/ping');

$layoutAssetsSub = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf, '/assets'),
    sidebar: new Sidebar($security, $csrf, '/assets'),
    footer: new Footer($security, $csrf, '/assets'),
    alerts: new Alerts($security, $csrf, '/assets'),
    appName: 'API Builder',
    baseUrlPath: '/assets',
);
$assetsSubLoginHtml = (new AuthView($security, $csrf, $layoutAssetsSub))->renderLogin();
$assert(str_contains($assetsSubLoginHtml, 'href="/assets/assets/css/app.css"'), 'Colisão /assets: CSS gera /assets/assets/css/app.css');
$assert(str_contains($assetsSubLoginHtml, 'src="/assets/assets/js/app.js"'), 'Colisão /assets: JS gera /assets/assets/js/app.js');

// Compatibilidade na raiz (baseUrlPath vazio)
$layoutRoot = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf),
    sidebar: new Sidebar($security, $csrf),
    footer: new Footer($security, $csrf),
    alerts: new Alerts($security, $csrf),
);
$rootLoginHtml = (new AuthView($security, $csrf, $layoutRoot))->renderLogin();
$assert(str_contains($rootLoginHtml, '<meta name="app-base-path" content="">'), 'Modo raiz: meta app-base-path vazio');
$assert(str_contains($rootLoginHtml, 'href="/assets/css/app.css"'), 'Modo raiz: CSS permanece /assets/css/app.css');
$assert(str_contains($rootLoginHtml, 'action="/login"'), 'Modo raiz: form de login permanece /login');

echo sprintf("\nResumo Subpath: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
