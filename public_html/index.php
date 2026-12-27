<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Controllers\ApiEngineController;
use App\Controllers\AuthController;
use App\Controllers\DashboardController;
use App\Controllers\DatabasesController;
use App\Controllers\DocsController;
use App\Controllers\EndpointsController;
use App\Controllers\InstallController;
use App\Controllers\LogsController;
use App\Controllers\OAuthController;
use App\Controllers\SettingsController;
use App\Controllers\SqlExecutorController;
use App\Controllers\UsersController;
use App\Core\Autoloader;
use App\Core\Crypto;
use App\Core\Csrf;
use App\Core\Database;
use App\Core\EnvLoader;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\AuthMiddleware;
use App\Middleware\CsrfMiddleware;
use App\Middleware\RateLimitMiddleware;
use App\Middleware\RoleMiddleware;
use App\Models\ApiDatabaseRepository;
use App\Models\AppSettingsRepository;
use App\Models\AuditLogRepository;
use App\Models\DashboardRepository;
use App\Models\EndpointRepository;
use App\Models\LogRepository;
use App\Models\OAuthRepository;
use App\Models\RateLimitRepository;
use App\Models\UserRepository;
use App\Models\UserRole;
use App\Services\ApiEngineService;
use App\Services\AuthService;
use App\Services\DatabaseConnectionService;
use App\Services\EndpointExecutor;
use App\Services\EndpointService;
use App\Services\InstallService;
use App\Services\LogService;
use App\Services\OAuth2Service;
use App\Services\PasswordService;
use App\Services\PhpRoutineValidator;
use App\Services\SettingsService;
use App\Services\SqlExecutorService;
use App\Services\UploadService;
use App\Services\UserManagementService;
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

$basePath = dirname(__DIR__);

require_once $basePath . '/app/Core/Autoloader.php';

$autoloader = new Autoloader($basePath . '/app', 'App\\');
$autoloader->register();

$security = new Security();
$config = AppConfig::fromEnv([], $basePath);
$logger = new Logger($config->logsPath());
$baseUrlPath = Request::detectBasePathFromScriptName($_SERVER);
$request = Request::create(
    method: (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
    uri: (string) ($_SERVER['REQUEST_URI'] ?? '/'),
    remoteAddr: (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'),
    basePath: $baseUrlPath,
);
$earlyCorsHeaders = [];

try {
    $envLoader = new EnvLoader();
    $env = $envLoader->loadIfExists($basePath . '/.env');
    $config = AppConfig::fromEnv($env, $basePath);

    $configuredBaseUrlPath = $config->baseUrlPath();
    if ($configuredBaseUrlPath !== '') {
        $baseUrlPath = $configuredBaseUrlPath;
    }

    $validTimezones = DateTimeZone::listIdentifiers();
    $timezone = in_array($config->appTimezone, $validTimezones, true) ? $config->appTimezone : 'UTC';
    date_default_timezone_set($timezone);

    $sensitiveLiterals = array_values(array_filter(
        [$config->encryptionKey, $config->dbPass],
        static fn (string $v): bool => $v !== ''
    ));
    $logger = new Logger(logDir: $config->logsPath(), sensitiveLiterals: $sensitiveLiterals);

    $database = new Database($config);
    $auditLogRepository = new AuditLogRepository($database, $sensitiveLiterals);
    $appSettingsRepository = new AppSettingsRepository($database);
    $settingsService = new SettingsService(
        store: $appSettingsRepository,
        auditLog: $auditLogRepository,
        logger: $logger,
        fallbackTimezone: $timezone,
    );

    $contentTypeHeader = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
    $isMultipartUpload = str_starts_with($contentTypeHeader, 'multipart/form-data');

    if ($config->isInstalled()) {
        $runtimeTimezone = $settingsService->timezone();
        date_default_timezone_set($runtimeTimezone);
        $maxPayloadKb = $settingsService->maxPayloadKb();
        $maxUploadKbForBody = $settingsService->maxUploadKb();
        $effectiveMaxBodyKb = $isMultipartUpload ? max($maxPayloadKb, $maxUploadKbForBody + 64) : $maxPayloadKb;
        $maxPayloadBytes = $effectiveMaxBodyKb * 1024;
    } else {
        $maxPayloadBytes = 1048576;
    }

    $request = Request::fromGlobals(
        trustedProxies: $config->trustedProxies,
        maxBodyBytes: $maxPayloadBytes,
        basePath: $baseUrlPath,
    );

    $isApiRoute = str_starts_with($request->path, '/api/') || $request->path === '/api';
    $earlyCorsHeaders = [];
    if ($isApiRoute) {
        $earlyOrigins = $config->isInstalled() ? $settingsService->corsAllowedOrigins() : '*';
        $earlyMethods = $config->isInstalled() ? $settingsService->corsAllowedMethods() : 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
        $earlyHeaders = $config->isInstalled() ? $settingsService->corsAllowedHeaders() : 'Authorization, Content-Type, Accept';
        if ($earlyOrigins !== '') {
            $earlyCorsHeaders['Access-Control-Allow-Origin'] = $earlyOrigins;
            if ($earlyOrigins !== '*') {
                $earlyCorsHeaders['Vary'] = 'Origin';
            }
        }
        if ($earlyMethods !== '') {
            $earlyCorsHeaders['Access-Control-Allow-Methods'] = $earlyMethods;
        }
        if ($earlyHeaders !== '') {
            $earlyCorsHeaders['Access-Control-Allow-Headers'] = $earlyHeaders;
        }
    }

    if ($request->bodyTooLarge) {
        $response = $request->expectsJson()
            ? Response::errorJson('payload_too_large', 'O corpo da requisição excede o limite permitido.', 413, $earlyCorsHeaders)
            : Response::text('413 — Payload excede o limite permitido.', 413);
    } elseif ($request->hasInvalidJson) {
        $response = Response::errorJson('invalid_json', 'O corpo JSON enviado é inválido.', 400, $earlyCorsHeaders);
    } else {
        $isStatelessRoute = str_starts_with($request->path, '/api/')
            || $request->path === '/api'
            || str_starts_with($request->path, '/oauth/');

        $sessionIdleTimeout = $config->isInstalled()
            ? $settingsService->sessionIdleTimeoutSeconds()
            : 1800;

        $sessionCookiePath = $baseUrlPath !== '' ? $baseUrlPath : '/';
        $session = new Session(
            idleTimeoutSeconds: $sessionIdleTimeout,
            useNativeSession: !$isStatelessRoute,
            cookiePath: $sessionCookiePath,
        );
        if (!$isStatelessRoute) {
            $session->start($request->isHttps);
        }

        $csrf = new Csrf($session);
        $crypto = $config->hasValidEncryptionKey() ? new Crypto($config->encryptionKey) : null;
        $userRepository = new UserRepository($database);
        $rateLimitRepository = new RateLimitRepository($database);
        $dashboardRepository = new DashboardRepository($database);
        $apiDatabaseRepository = new ApiDatabaseRepository($database);
        $oauthRepository = new OAuthRepository($database);
        $endpointRepository = new EndpointRepository($database);
        $logRepository = new LogRepository($database);
        $passwordService = new PasswordService();

        $installService = new InstallService(
            config: $config,
            envLoader: $envLoader,
            database: $database,
            userRepository: $userRepository,
            passwordService: $passwordService,
            auditLogRepository: $auditLogRepository,
            logger: $logger,
        );

        $authService = new AuthService(
            session: $session,
            csrf: $csrf,
            userRepository: $userRepository,
            passwordService: $passwordService,
            auditLogRepository: $auditLogRepository,
            logger: $logger,
        );

        $userManagementService = new UserManagementService(
            users: $userRepository,
            passwordService: $passwordService,
            auditLog: $auditLogRepository,
            logger: $logger,
        );

        $databaseConnectionService = new DatabaseConnectionService(
            store: $apiDatabaseRepository,
            connector: $database,
            crypto: $crypto,
            security: $security,
            auditLog: $auditLogRepository,
            logger: $logger,
            config: $config,
        );

        $oauthTtl = $config->isInstalled()
            ? $settingsService->oauthTokenTtlSeconds()
            : OAuth2Service::DEFAULT_TOKEN_TTL_SECONDS;

        $oauth2Service = new OAuth2Service(
            store: $oauthRepository,
            passwordService: $passwordService,
            auditLog: $auditLogRepository,
            logger: $logger,
            tokenTtlSeconds: $oauthTtl,
        );

        $blockedFunctions = $config->isInstalled()
            ? $settingsService->blockedPhpFunctions()
            : PhpRoutineValidator::DEFAULT_BLOCKED_FUNCTIONS;
        $maxUploadKb = $config->isInstalled() ? $settingsService->maxUploadKb() : 512;
        $routineTimeoutSeconds = $config->isInstalled() ? $settingsService->routineTimeoutSeconds() : 15;

        $phpRoutineValidator = new PhpRoutineValidator($blockedFunctions);
        $uploadService = new UploadService(
            scriptsDir: $config->scriptsPath(),
            validator: $phpRoutineValidator,
            security: $security,
            maxUploadKb: $maxUploadKb,
        );

        $endpointService = new EndpointService(
            store: $endpointRepository,
            databaseStore: $apiDatabaseRepository,
            validator: $phpRoutineValidator,
            uploadService: $uploadService,
            auditLog: $auditLogRepository,
            logger: $logger,
        );

        $endpointExecutor = new EndpointExecutor(
            uploadService: $uploadService,
            validator: $phpRoutineValidator,
            logger: $logger,
            timeoutSeconds: $routineTimeoutSeconds,
            exposeDebugErrors: (!$config->isProduction() && $config->appDebug),
        );

        $apiEngineService = new ApiEngineService(
            store: $endpointRepository,
            executor: $endpointExecutor,
            oauthService: $oauth2Service,
            databaseConnectionService: $databaseConnectionService,
            logger: $logger,
            corsAllowedOrigins: $config->isInstalled() ? $settingsService->corsAllowedOrigins() : '*',
            corsAllowedMethods: $config->isInstalled() ? $settingsService->corsAllowedMethods() : 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
            corsAllowedHeaders: $config->isInstalled() ? $settingsService->corsAllowedHeaders() : 'Authorization, Content-Type, Accept',
        );

        $logService = new LogService(
            store: $logRepository,
            auditLog: $auditLogRepository,
            logger: $logger,
            security: $security,
            logsDir: $config->logsPath(),
        );

        $sqlExecutorService = new SqlExecutorService(
            databaseService: $databaseConnectionService,
            config: $config,
            auditLog: $auditLogRepository,
            logger: $logger,
        );

        $appName = $config->isInstalled() ? $settingsService->appName() : 'PHP RESTful API Builder';

        $layoutView = new LayoutView(
            security: $security,
            csrf: $csrf,
            header: new Header($security, $csrf, $baseUrlPath),
            sidebar: new Sidebar($security, $csrf, $baseUrlPath),
            footer: new Footer($security, $csrf, $baseUrlPath),
            alerts: new Alerts($security, $csrf, $baseUrlPath),
            appName: $appName,
            baseUrlPath: $baseUrlPath,
        );

        $installController = new InstallController(
            installService: $installService,
            installView: new InstallView($security, $csrf, $layoutView),
            session: $session,
        );

        $authController = new AuthController(
            authService: $authService,
            installService: $installService,
            authView: new AuthView($security, $csrf, $layoutView),
            session: $session,
            rateLimitStore: $rateLimitRepository,
        );

        $dashboardController = new DashboardController(
            authProvider: $authService,
            dashboardRepository: $dashboardRepository,
            dashboardView: new DashboardView($security, $csrf, $layoutView),
            session: $session,
        );

        $usersController = new UsersController(
            authProvider: $authService,
            userService: $userManagementService,
            usersView: new UsersView($security, $csrf, $layoutView),
            session: $session,
        );

        $databasesController = new DatabasesController(
            authProvider: $authService,
            databaseService: $databaseConnectionService,
            databasesView: new DatabasesView($security, $csrf, $layoutView),
            session: $session,
        );

        $sqlExecutorController = new SqlExecutorController(
            authProvider: $authService,
            databaseService: $databaseConnectionService,
            sqlExecutorService: $sqlExecutorService,
            sqlExecutorView: new SqlExecutorView($security, $csrf, $layoutView),
            session: $session,
        );

        $oauthController = new OAuthController(
            authProvider: $authService,
            oauthService: $oauth2Service,
            oauthView: new OAuthView($security, $csrf, $layoutView, $config->appUrl),
            session: $session,
        );

        $endpointsController = new EndpointsController(
            authProvider: $authService,
            endpointService: $endpointService,
            databaseService: $databaseConnectionService,
            endpointsView: new EndpointsView($security, $csrf, $layoutView),
            session: $session,
        );

        $logsController = new LogsController(
            authProvider: $authService,
            logService: $logService,
            settingsService: $settingsService,
            logsView: new LogsView($security, $csrf, $layoutView),
            session: $session,
        );

        $settingsController = new SettingsController(
            authProvider: $authService,
            settingsService: $settingsService,
            settingsView: new SettingsView($security, $csrf, $layoutView),
            session: $session,
        );

        $docsController = new DocsController(
            authProvider: $authService,
            endpointStore: $endpointRepository,
            settingsService: $settingsService,
            docsView: new DocsView($security, $csrf, $layoutView),
            session: $session,
            appUrl: $config->appUrl,
        );

        $csrfMiddleware = new CsrfMiddleware($csrf);
        $authMiddleware = new AuthMiddleware($authService, $session);
        $adminOnlyMiddleware = new RoleMiddleware($authService, [UserRole::Admin]);
        $adminOrDevMiddleware = new RoleMiddleware($authService, [UserRole::Admin, UserRole::Developer]);
        $loginRateLimit = new RateLimitMiddleware(
            store: $rateLimitRepository,
            logger: $logger,
            scope: 'login',
            maxHits: $config->isInstalled() ? $settingsService->loginMaxAttemptsPer15m() : 10,
            windowSeconds: 900,
        );
        $oauthTokenRateLimit = new RateLimitMiddleware(
            store: $rateLimitRepository,
            logger: $logger,
            scope: 'oauth_token',
            maxHits: 30,
            windowSeconds: 60,
        );
        $apiEngineRateLimit = new RateLimitMiddleware(
            store: $rateLimitRepository,
            logger: $logger,
            scope: 'api_engine',
            maxHits: $config->isInstalled() ? $settingsService->rateLimitRequestsPerMinute() : 60,
            windowSeconds: 60,
        );
        $apiEngineController = new ApiEngineController(
            engineService: $apiEngineService,
            rateLimitMiddleware: $apiEngineRateLimit,
        );

        $router = new Router();

        // Rota Raiz (/) — Redirecionamento inteligente
        $router->get('/', static function () use ($installService, $authService): Response {
            if (!$installService->isInstalled()) {
                return Response::redirect('/install', 302);
            }

            if ($authService->currentUser() !== null) {
                return Response::redirect('/admin/dashboard', 302);
            }

            return Response::redirect('/login', 302);
        });

        // Instalação inicial (/install)
        $router->get('/install', $installController->show(...));
        $router->post('/install', $installController->submit(...), [$csrfMiddleware]);

        // Autenticação do painel (/login, POST /logout)
        $router->get('/login', $authController->showLogin(...));
        $router->post('/login', $authController->login(...), [$csrfMiddleware, $loginRateLimit]);
        $router->post('/logout', $authController->logout(...), [$authMiddleware, $csrfMiddleware]);

        // Perfil: Alteração da própria senha (/admin/profile/password)
        $router->get('/admin/profile/password', $authController->showChangePassword(...), [$authMiddleware]);
        $router->post(
            '/admin/profile/password',
            $authController->changePassword(...),
            [$authMiddleware, $csrfMiddleware]
        );

        // Dashboard (/admin/dashboard)
        $router->get('/admin/dashboard', $dashboardController->index(...), [$authMiddleware]);

        // Administração de Usuários (/admin/users — exclusivo admin)
        $router->get('/admin/users', $usersController->index(...), [$authMiddleware, $adminOnlyMiddleware]);
        $router->get('/admin/users/create', $usersController->create(...), [$authMiddleware, $adminOnlyMiddleware]);
        $router->post(
            '/admin/users',
            $usersController->store(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );
        $router->get(
            '/admin/users/{id}/edit',
            $usersController->edit(...),
            [$authMiddleware, $adminOnlyMiddleware]
        );
        $router->post(
            '/admin/users/{id}/edit',
            $usersController->update(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );
        $router->get(
            '/admin/users/{id}/reset-password',
            $usersController->showResetPassword(...),
            [$authMiddleware, $adminOnlyMiddleware]
        );
        $router->post(
            '/admin/users/{id}/reset-password',
            $usersController->resetPassword(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/users/{id}/toggle-status',
            $usersController->toggleStatus(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/users/{id}/delete',
            $usersController->delete(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );

        // Gerenciamento de Bancos de Dados das APIs (/admin/databases — admin e developer)
        $router->get('/admin/databases', $databasesController->index(...), [$authMiddleware, $adminOrDevMiddleware]);
        $router->get(
            '/admin/databases/create',
            $databasesController->create(...),
            [$authMiddleware, $adminOrDevMiddleware]
        );
        $router->post(
            '/admin/databases',
            $databasesController->store(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->get(
            '/admin/databases/{id}/edit',
            $databasesController->edit(...),
            [$authMiddleware, $adminOrDevMiddleware]
        );
        $router->post(
            '/admin/databases/{id}/edit',
            $databasesController->update(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/databases/{id}/test',
            $databasesController->test(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/databases/{id}/toggle-status',
            $databasesController->toggleStatus(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/databases/{id}/delete',
            $databasesController->delete(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );

        // Mini Executor SQL (/admin/databases/{id}/sql — exclusivo admin, apenas bancos de api_databases)
        $router->get(
            '/admin/databases/{id}/sql',
            $sqlExecutorController->show(...),
            [$authMiddleware, $adminOnlyMiddleware]
        );
        $router->post(
            '/admin/databases/{id}/sql',
            $sqlExecutorController->execute(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );

        // Servidor OAuth2 público (POST /oauth/token — client_credentials)
        $router->post('/oauth/token', $oauthController->token(...), [$oauthTokenRateLimit]);

        // Gestão de Contas e Tokens OAuth2 (/admin/oauth — admin e developer)
        $router->get('/admin/oauth', $oauthController->index(...), [$authMiddleware, $adminOrDevMiddleware]);
        $router->get('/admin/oauth/create', $oauthController->create(...), [$authMiddleware, $adminOrDevMiddleware]);
        $router->post(
            '/admin/oauth',
            $oauthController->store(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->get(
            '/admin/oauth/{id}/edit',
            $oauthController->edit(...),
            [$authMiddleware, $adminOrDevMiddleware]
        );
        $router->post(
            '/admin/oauth/{id}/edit',
            $oauthController->update(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/{id}/regenerate-secret',
            $oauthController->regenerateSecret(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/{id}/toggle-status',
            $oauthController->toggleStatus(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/{id}/revoke-tokens',
            $oauthController->revokeClientTokens(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/{id}/delete',
            $oauthController->delete(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/tokens/{id}/revoke',
            $oauthController->revokeToken(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/oauth/tokens/purge-expired',
            $oauthController->purgeExpiredTokens(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );

        // Endpoints, Verbos HTTP e Rotinas PHP (/admin/endpoints — leitura: todos; escrita: admin e developer)
        $router->get('/admin/endpoints', $endpointsController->index(...), [$authMiddleware]);
        $router->get(
            '/admin/endpoints/create',
            $endpointsController->create(...),
            [$authMiddleware, $adminOrDevMiddleware]
        );
        $router->post(
            '/admin/endpoints',
            $endpointsController->store(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->get('/admin/endpoints/{id}', $endpointsController->show(...), [$authMiddleware]);
        $router->get(
            '/admin/endpoints/{id}/edit',
            $endpointsController->edit(...),
            [$authMiddleware, $adminOrDevMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/edit',
            $endpointsController->update(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/toggle-status',
            $endpointsController->toggleStatus(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/delete',
            $endpointsController->delete(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods',
            $endpointsController->storeMethod(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods/{methodId}/edit',
            $endpointsController->updateMethod(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods/{methodId}/delete',
            $endpointsController->deleteMethod(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->get(
            '/admin/endpoints/{id}/methods/{methodId}/routine',
            $endpointsController->showRoutine(...),
            [$authMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods/{methodId}/routine/inline',
            $endpointsController->saveInlineRoutine(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods/{methodId}/routine/upload',
            $endpointsController->uploadRoutine(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );
        $router->post(
            '/admin/endpoints/{id}/methods/{methodId}/routine/{routineId}/activate',
            $endpointsController->activateRoutine(...),
            [$authMiddleware, $adminOrDevMiddleware, $csrfMiddleware]
        );

        // Logs & Auditoria (/admin/logs — requisições: todos; auditoria/erros/expurgo: admin)
        $router->get('/admin/logs', $logsController->index(...), [$authMiddleware]);
        $router->post(
            '/admin/logs/purge',
            $logsController->purgeApiLogs(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );

        // Configurações Globais (/admin/settings — exclusivo admin)
        $router->get('/admin/settings', $settingsController->index(...), [$authMiddleware, $adminOnlyMiddleware]);
        $router->post(
            '/admin/settings',
            $settingsController->update(...),
            [$authMiddleware, $adminOnlyMiddleware, $csrfMiddleware]
        );

        // Documentação Dinâmica da API (/admin/docs — todos os usuários autenticados)
        $router->get('/admin/docs', $docsController->index(...), [$authMiddleware]);

        // Healthcheck público para diagnóstico (sem expor PHP_VERSION nem detalhes internos em produção)
        $router->get('/api/health', static function () use ($config, $apiEngineService): Response {
            $payload = $config->isProduction()
                ? ['status' => 'ok']
                : [
                    'status' => 'ok',
                    'application' => 'PHP RESTful API Builder',
                    'installed' => $config->isInstalled(),
                    'php_version' => PHP_VERSION,
                ];

            return $apiEngineService->applyCorsHeaders(Response::json($payload, 200));
        });

        // Fallback da Engine REST dinâmica para todas as APIs criadas sob /api/...
        $router->setFallback($apiEngineController->handle(...));

        $response = $router->dispatch($request);
    }
} catch (Throwable $exception) {
    $logger->error('Exceção não tratada no Front Controller', [
        'exception' => $exception::class,
        'message' => $exception->getMessage(),
        'file' => $exception->getFile(),
        'line' => $exception->getLine(),
        'path' => $request->path,
        'method' => $request->method,
        'ip' => $request->clientIp,
    ]);

    if ($request->expectsJson()) {
        $message = (!$config->isProduction() && $config->appDebug)
            ? $exception->getMessage()
            : 'Erro interno do servidor.';
        $response = Response::errorJson('internal_server_error', $message, 500, $earlyCorsHeaders);
    } else {
        $safeMessage = (!$config->isProduction() && $config->appDebug)
            ? $security->escape($exception->getMessage())
            : 'Ocorreu um erro interno inesperado.';
        $errorCssHref = $security->escape($baseUrlPath . '/assets/css/app.css');
        $html = '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8">'
            . '<title>Erro Interno</title><link rel="stylesheet" href="' . $errorCssHref . '"></head>'
            . '<body class="public-body"><main class="public-shell"><section class="card card-narrow">'
            . '<h1 class="card-title">500 — Erro Interno do Servidor</h1>'
            . '<p class="card-subtitle">' . $safeMessage . '</p>'
            . '</section></main></body></html>';
        $response = Response::html($html, 500);
    }
}

$response = $response->withBasePathPrefix($baseUrlPath);
$security->applyHeaders($response, $request->isHttps)->send();
