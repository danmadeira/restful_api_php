<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Controllers\DocsController;
use App\Controllers\LogsController;
use App\Controllers\SettingsController;
use App\Controllers\SqlExecutorController;
use App\Core\Autoloader;
use App\Core\Crypto;
use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Security;
use App\Core\Session;
use App\Models\ApiDatabase;
use App\Models\ApiDatabaseStoreInterface;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use App\Models\AppSettingsStoreInterface;
use App\Models\AuditLogRepository;
use App\Models\AuditRecorderInterface;
use App\Models\EndpointStoreInterface;
use App\Models\LogStoreInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Services\DatabaseConnectorInterface;
use App\Services\LogService;
use App\Services\SettingsService;
use App\Services\SqlExecutorService;
use App\Views\Databases\DatabasesView;
use App\Views\Databases\SqlExecutorView;
use App\Views\Endpoints\EndpointsView;
use App\Views\Layout\Alerts;
use App\Views\Layout\Footer;
use App\Views\Layout\Header;
use App\Views\Layout\LayoutView;
use App\Views\Layout\Sidebar;
use App\Views\Logs\LogsView;
use App\Views\Settings\DocsView;
use App\Views\Settings\SettingsView;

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

$tmpLogsDir = sys_get_temp_dir() . '/api_builder_c7_logs_' . bin2hex(random_bytes(5));
mkdir($tmpLogsDir, 0750, true);

$security = new Security();
$logger = new Logger($tmpLogsDir, ['supersecretliteralvalue']);
$session = new Session(useNativeSession: false);
$csrf = new Csrf($session);
$encKey = bin2hex(random_bytes(32));
$crypto = new Crypto($encKey);

$config = AppConfig::fromEnv([
    'APP_ENV' => 'testing',
    'APP_DEBUG' => 'false',
    'APP_URL' => 'https://api.exemplo.com',
    'APP_TIMEZONE' => 'America/Sao_Paulo',
    'APP_ENCRYPTION_KEY' => $encKey,
    'DB_HOST' => '127.0.0.1',
    'DB_PORT' => '3306',
    'DB_NAME' => 'api_builder_main',
    'DB_USER' => 'builder_user',
    'DB_PASS' => 'builder_secret',
], $basePath);

$adminUser = new User(1, 'Admin', 'admin', 'admin@local', 'hash', UserRole::Admin, true, '2026-01-01 00:00:00', '2026-01-01 00:00:00');
$devUser = new User(2, 'Developer', 'dev', 'dev@local', 'hash', UserRole::Developer, true, '2026-01-01 00:00:00', '2026-01-01 00:00:00');
$viewerUser = new User(3, 'Viewer', 'viewer', 'viewer@local', 'hash', UserRole::Viewer, true, '2026-01-01 00:00:00', '2026-01-01 00:00:00');

// Fakes em memória
$auditSink = new class () implements AuditRecorderInterface {
    /** @var list<array<string, mixed>> */
    public array $events = [];

    public function record(?int $userId, string $action, string $entityType, ?string $entityId, array $details, string $ipAddress): void
    {
        $this->events[] = [
            'user_id' => $userId,
            'action' => $action,
            'entity_type' => $entityType,
            'entity_id' => $entityId,
            'details' => AuditLogRepository::redactDetails($details),
            'ip' => $ipAddress,
        ];
    }
};

$settingsStore = new class () implements AppSettingsStoreInterface {
    /** @var array<string, string> */
    public array $data = [];
    public bool $throwOnRead = false;

    public function findAll(): array
    {
        if ($this->throwOnRead) {
            throw new RuntimeException('DB offline');
        }

        return $this->data;
    }

    public function upsertMany(array $settings): void
    {
        foreach ($settings as $k => $v) {
            $this->data[$k] = $v;
        }
    }
};

$logStore = new class () implements LogStoreInterface {
    /** @var list<array<string, mixed>> */
    public array $apiLogs = [];
    /** @var list<array<string, mixed>> */
    public array $auditLogs = [];
    public ?string $lastPurgeCutoff = null;

    public function searchApiRequestLogs(array $filters, int $limit, int $offset): array
    {
        $filtered = array_values(array_filter($this->apiLogs, static function (array $row) use ($filters): bool {
            if (($filters['path'] ?? '') !== '' && !str_contains((string) $row['path'], (string) $filters['path'])) {
                return false;
            }
            if (($filters['http_method'] ?? '') !== '' && $row['http_method'] !== $filters['http_method']) {
                return false;
            }
            if (($filters['client_id'] ?? '') !== '' && !str_contains((string) ($row['client_identifier'] ?? ''), (string) $filters['client_id'])) {
                return false;
            }

            return true;
        }));

        return [
            'items' => array_slice($filtered, $offset, $limit),
            'total' => count($filtered),
        ];
    }

    public function purgeApiRequestLogsBefore(string $cutoffUtc): int
    {
        $this->lastPurgeCutoff = $cutoffUtc;
        $beforeCount = count($this->apiLogs);
        $this->apiLogs = array_values(array_filter(
            $this->apiLogs,
            static fn (array $r): bool => (string) $r['created_at'] >= $cutoffUtc
        ));

        return $beforeCount - count($this->apiLogs);
    }

    public function purgeAllApiRequestLogs(): int
    {
        $count = count($this->apiLogs);
        $this->apiLogs = [];

        return $count;
    }

    public function searchAuditLogs(array $filters, int $limit, int $offset): array
    {
        return [
            'items' => array_slice($this->auditLogs, $offset, $limit),
            'total' => count($this->auditLogs),
        ];
    }
};

// 1. Redaction em AuditLogRepository
$redacted = AuditLogRepository::redactDetails([
    'username' => 'admin',
    'password' => 'MinhaSenha123!',
    'client_secret' => 'sec_abc123',
    'plain_note' => 'Chave vazada: ' . $encKey,
    'nested' => [
        'access_token' => 'tok_xyz',
        'note' => 'Header Authorization: Bearer tok1234567890',
    ],
], [$encKey]);
assertSame('admin', $redacted['username'], 'AuditLogRepository preserva campos não sensíveis');
assertSame('[REDACTED]', $redacted['password'], 'AuditLogRepository redige password');
assertSame('[REDACTED]', $redacted['client_secret'], 'AuditLogRepository redige client_secret');
assertTrue(!str_contains((string) $redacted['plain_note'], $encKey), 'AuditLogRepository redige literais sensíveis em chaves comuns');
assertSame('[REDACTED]', $redacted['nested']['access_token'], 'AuditLogRepository redige token aninhado');
assertTrue(
    !str_contains((string) $redacted['nested']['note'], 'tok1234567890'),
    'AuditLogRepository redige Bearer token embutido em texto'
);

// 2. SettingsService
$settingsService = new SettingsService($settingsStore, $auditSink, $logger, 'America/Sao_Paulo');
$settingsStore->throwOnRead = true;
$fallbackSettings = $settingsService->getAll(forceReload: true);
assertSame('PHP RESTful API Builder', $fallbackSettings['app_name'], 'SettingsService faz fallback seguro quando DB indisponível');
$settingsStore->throwOnRead = false;

$devUpdate = $settingsService->updateSettings($devUser, SettingsService::DEFAULTS, '127.0.0.1');
assertTrue(!$devUpdate['success'], 'SettingsService bloqueia developer de alterar configurações');

$badUpdate = $settingsService->updateSettings($adminUser, array_merge(SettingsService::DEFAULTS, [
    'timezone' => 'Mars/Olympus',
    'rate_limit_requests_per_minute' => '1',
    'cors_allowed_origins' => "https://ok.com\r\nX-Injected: 1",
    'blocked_php_functions' => 'exec,invalid-fn!',
]), '127.0.0.1');
assertTrue(!$badUpdate['success'], 'SettingsService rejeita valores inválidos');
assertTrue(count($badUpdate['errors']) >= 4, 'SettingsService retorna todas as mensagens de erro de validação');

$goodUpdate = $settingsService->updateSettings($adminUser, array_merge(SettingsService::DEFAULTS, [
    'app_name' => 'Minha API Platform',
    'timezone' => 'UTC',
    'rate_limit_requests_per_minute' => '120',
    'cors_allowed_origins' => 'https://frontend.exemplo.com',
    'blocked_php_functions' => 'exec, system, passthru',
]), '127.0.0.1');
assertTrue($goodUpdate['success'], 'SettingsService salva configurações válidas como admin');
assertSame('Minha API Platform', $settingsService->appName(), 'SettingsService reflete app_name atualizado');
assertSame(120, $settingsService->rateLimitRequestsPerMinute(), 'SettingsService reflete rate limit atualizado');
assertSame(['exec', 'system', 'passthru'], $settingsService->blockedPhpFunctions(), 'SettingsService normaliza lista de funções bloqueadas');
assertTrue(
    end($auditSink->events)['action'] === 'settings.updated',
    'SettingsService registra evento settings.updated na auditoria'
);

$emptyBlockedUpdate = $settingsService->updateSettings($adminUser, array_merge($settingsService->getAll(), [
    'blocked_php_functions' => '',
]), '127.0.0.1');
assertTrue($emptyBlockedUpdate['success'], 'SettingsService permite limpar blocked_php_functions intencionalmente');
$settingsService->getAll(forceReload: true);
assertSame([], $settingsService->blockedPhpFunctions(), 'SettingsService preserva blocked_php_functions vazio após reload do banco');
$settingsService->updateSettings($adminUser, array_merge($settingsService->getAll(), [
    'blocked_php_functions' => 'exec,system,passthru',
]), '127.0.0.1');

// 3. LogService (filtros, retenção, RBAC e anti-path-traversal)
$logStore->apiLogs = [
    [
        'id' => 1,
        'endpoint_id' => 10,
        'path' => '/api/v1/orders',
        'http_method' => 'GET',
        'ip_address' => '127.0.0.1',
        'http_status' => 200,
        'duration_ms' => 12,
        'oauth_client_id' => 1,
        'client_identifier' => 'cli_alpha',
        'created_at' => gmdate('Y-m-d H:i:s', time() - (45 * 86400)),
    ],
    [
        'id' => 2,
        'endpoint_id' => 10,
        'path' => '/api/v1/orders',
        'http_method' => 'POST',
        'ip_address' => '127.0.0.1',
        'http_status' => 201,
        'duration_ms' => 25,
        'oauth_client_id' => 2,
        'client_identifier' => 'cli_beta',
        'created_at' => gmdate('Y-m-d H:i:s'),
    ],
];
$logStore->auditLogs = [
    [
        'id' => 1,
        'user_id' => 1,
        'actor_name' => 'admin',
        'action' => 'settings.updated',
        'entity_type' => 'app_settings',
        'entity_id' => 'global',
        'details_json' => '{"changed_keys":["app_name"]}',
        'ip_address' => '127.0.0.1',
        'created_at' => gmdate('Y-m-d H:i:s'),
    ],
];

$logService = new LogService($logStore, $auditSink, $logger, $security, $tmpLogsDir);
$filteredReqs = $logService->listApiRequestLogs(['http_method' => 'POST', 'client_id' => 'beta'], 1, 20);
assertSame(1, $filteredReqs['total'], 'LogService filtra api_request_logs por verbo e client_id');

$clampedPage = $logService->listApiRequestLogs([], 99, 10);
assertSame(1, $clampedPage['page'], 'LogService ajusta página acima do limite para última página válida');
assertSame(2, count($clampedPage['items']), 'LogService reconsulta itens ao ajustar página fora do intervalo');

$devPurge = $logService->purgeApiRequestLogs($devUser, 'retention', 30, '127.0.0.1');
assertTrue(!$devPurge['success'], 'LogService bloqueia expurgo de logs para developer');

$adminPurge = $logService->purgeApiRequestLogs($adminUser, 'retention', 30, '127.0.0.1');
assertTrue($adminPurge['success'] && $adminPurge['deleted'] === 1, 'LogService expurga logs mais antigos que a retenção configurada');

assertTrue(!$logService->listAuditLogs($devUser, [])['allowed'], 'LogService bloqueia leitura de audit_logs para developer');
assertTrue($logService->listAuditLogs($adminUser, [])['allowed'], 'LogService permite leitura de audit_logs para admin');

$logger->error('Falha simulada com Bearer abcdef123456', ['password' => 'segredo']);
$errorFiles = $logService->listErrorLogFiles($adminUser);
assertTrue(count($errorFiles) >= 1, 'LogService lista arquivos .log em storage/logs para admin');
assertSame([], $logService->listErrorLogFiles($viewerUser), 'LogService não expõe arquivos de erro para viewer');

$traversalAttempt = $logService->readErrorLogFile($adminUser, '../.env');
assertTrue(!$traversalAttempt['valid'], 'LogService bloqueia path traversal em leitura de arquivo de log');

$validLogRead = $logService->readErrorLogFile($adminUser, $errorFiles[0]['name']);
assertTrue($validLogRead['valid'] && count($validLogRead['entries']) >= 1, 'LogService lê entradas JSONL do arquivo de log');
assertTrue(
    !str_contains($validLogRead['entries'][0]['message'], 'abcdef123456'),
    'Entradas lidas do arquivo de log mantêm redaction de Bearer token'
);

// 4. SqlExecutorService (isolamento + limite de linhas + auditoria + RBAC)
$sqlitePdo = new PDO('sqlite::memory:');
$sqlitePdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$sqlitePdo->exec('CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)');
for ($i = 1; $i <= 8; $i++) {
    $sqlitePdo->exec("INSERT INTO items (name) VALUES ('Item {$i}')");
}

$encryptedPass = $crypto->encrypt('api_db_pass');
$apiDbStore = new class ($encryptedPass) implements ApiDatabaseStoreInterface {
    /** @var array<int, ApiDatabase> */
    public array $dbs = [];

    public function __construct(string $encPass)
    {
        $this->dbs[1] = new ApiDatabase(1, 'API Clientes', '127.0.0.1', 3306, 'api_clientes_db', 'api_user', $encPass, 'utf8mb4', true, '2026-01-01', '2026-01-01', 0);
        $this->dbs[2] = new ApiDatabase(2, 'API Inativo', '127.0.0.1', 3306, 'api_inativo_db', 'api_user', $encPass, 'utf8mb4', false, '2026-01-01', '2026-01-01', 0);
        $this->dbs[3] = new ApiDatabase(3, 'Tentativa Main', 'localhost', 3306, 'api_builder_main', 'builder_user', $encPass, 'utf8mb4', true, '2026-01-01', '2026-01-01', 0);
    }

    public function findAllWithUsageCount(): array { return array_values($this->dbs); }
    public function findById(int $id): ?ApiDatabase { return $this->dbs[$id] ?? null; }
    public function existsByName(string $name, ?int $excludeId = null): bool { return false; }
    public function create(string $name, string $host, int $port, string $databaseName, string $username, string $passwordEncrypted, string $charset, bool $isActive): int { return 99; }
    public function update(int $id, string $name, string $host, int $port, string $databaseName, string $username, ?string $passwordEncrypted, string $charset, bool $isActive): void {}
    public function setActive(int $id, bool $isActive): void {}
    public function countUsage(int $id): int { return 0; }
    public function delete(int $id): void {}
};

$sqliteConnector = new class ($sqlitePdo) implements DatabaseConnectorInterface {
    public function __construct(private readonly PDO $pdo) {}
    public function createConnection(string $host, int $port, string $databaseName, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5, bool $forceUtc = false): PDO { return $this->pdo; }
    public function createServerConnection(string $host, int $port, string $username, string $password, string $charset = 'utf8mb4', int $timeoutSeconds = 5): PDO { return $this->pdo; }
};

$dbService = new DatabaseConnectionService($apiDbStore, $sqliteConnector, $crypto, $security, $auditSink, $logger, $config);
$sqlExecutor = new SqlExecutorService($dbService, $config, $auditSink, $logger, maxResultRows: 5);

assertTrue(!$sqlExecutor->execute($devUser, 1, 'SELECT * FROM items', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia developer');
assertTrue(!$sqlExecutor->execute($adminUser, 1, 'SELECT * FROM items', false, '127.0.0.1')['success'], 'SqlExecutorService exige confirmação explícita');
assertTrue(!$sqlExecutor->execute($adminUser, 2, 'SELECT * FROM items', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia banco desativado');
assertTrue(!$sqlExecutor->execute($adminUser, 3, 'SELECT 1', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia execução sobre API_BUILDER_DB');
assertTrue(!$sqlExecutor->execute($adminUser, 1, 'SELECT 1; DROP TABLE items', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia múltiplos statements');
assertTrue(!$sqlExecutor->execute($adminUser, 1, 'USE api_builder_main', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia comando USE');
assertTrue(!$sqlExecutor->execute($adminUser, 1, 'SELECT * FROM api_builder_main.users', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia referência cruzada ao banco principal');
assertTrue(!$sqlExecutor->execute($adminUser, 1, '/*!50000 USE api_builder_main */', true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia comentários condicionais executáveis (/*! ... */)');
assertTrue(!$sqlExecutor->execute($adminUser, 1, "SELECT * FROM items INTO OUTFILE '/tmp/pwn.txt'", true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia INTO OUTFILE');
assertTrue(!$sqlExecutor->execute($adminUser, 1, "SELECT LOAD_FILE('/etc/passwd')", true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia LOAD_FILE');
assertTrue(!$sqlExecutor->execute($adminUser, 1, "PREPARE s FROM 'SELECT 1'", true, '127.0.0.1')['success'], 'SqlExecutorService bloqueia PREPARE dinâmico');

$dupColResult = $sqlExecutor->execute($adminUser, 1, 'SELECT a.id, b.id FROM items a JOIN items b ON a.id = 1 AND b.id = 2', true, '127.0.0.1');
assertTrue($dupColResult['success'] && $dupColResult['rows'][0][0] === 1 && $dupColResult['rows'][0][1] === 2, 'SqlExecutorService preserva valores distintos em colunas com nomes duplicados (FETCH_NUM)');

$selectResult = $sqlExecutor->execute($adminUser, 1, 'SELECT id, name FROM items ORDER BY id ASC;', true, '127.0.0.1');
assertTrue($selectResult['success'], 'SqlExecutorService executa SELECT em api_databases para admin');
assertSame(5, $selectResult['row_count'], 'SqlExecutorService respeita limite máximo de linhas exibidas');
assertTrue($selectResult['truncated'], 'SqlExecutorService sinaliza truncamento quando há mais linhas');
assertSame('SELECT', $selectResult['command_type'], 'SqlExecutorService identifica tipo do comando SELECT');
assertSame('database.sql_executed', end($auditSink->events)['action'], 'SqlExecutorService audita execução bem-sucedida');

$insertResult = $sqlExecutor->execute($adminUser, 1, "INSERT INTO items (name) VALUES ('Item Novo')", true, '127.0.0.1');
assertTrue($insertResult['success'] && $insertResult['affected_rows'] === 1, 'SqlExecutorService executa DML e informa affected_rows');

$errSqlResult = $sqlExecutor->execute($adminUser, 1, 'SELECT * FROM tabela_inexistente', true, '127.0.0.1');
assertTrue(!$errSqlResult['success'], 'SqlExecutorService trata erro de SQL com segurança');
assertSame('database.sql_failed', end($auditSink->events)['action'], 'SqlExecutorService audita falha de SQL');

// 5. Controllers, Views, RBAC, DocsController e API Tester
$layoutView = new LayoutView(
    security: $security,
    csrf: $csrf,
    header: new Header($security, $csrf),
    sidebar: new Sidebar($security, $csrf),
    footer: new Footer($security, $csrf),
    alerts: new Alerts($security, $csrf),
    appName: $settingsService->appName(),
);

$currentUserBox = new class ($adminUser) implements AuthProviderInterface {
    public function __construct(public User $user) {}
    public function currentUser(): ?User { return $this->user; }
};

$logsController = new LogsController($currentUserBox, $logService, $settingsService, new LogsView($security, $csrf, $layoutView), $session);
$settingsController = new SettingsController($currentUserBox, $settingsService, new SettingsView($security, $csrf, $layoutView), $session);
$sqlController = new SqlExecutorController($currentUserBox, $dbService, $sqlExecutor, new SqlExecutorView($security, $csrf, $layoutView), $session);

// Viewer acessando /admin/logs?tab=requests (200) vs tab=audit (403) vs tab=errors (403)
$currentUserBox->user = $viewerUser;
$viewerLogsRes = $logsController->index(Request::create('GET', '/admin/logs?tab=requests', ['tab' => 'requests']));
assertSame(200, $viewerLogsRes->statusCode(), 'Viewer pode visualizar logs de requisições');
assertTrue(!str_contains($viewerLogsRes->body(), 'Auditoria do Painel'), 'Aba Auditoria oculta para viewer');
assertTrue(!str_contains($viewerLogsRes->body(), 'Limpar Tudo'), 'Botões de expurgo ocultos para viewer');

$viewerAuditRes = $logsController->index(Request::create('GET', '/admin/logs?tab=audit', ['tab' => 'audit']));
assertSame(403, $viewerAuditRes->statusCode(), 'Viewer recebe 403 ao tentar acessar aba de auditoria');

$viewerErrorsRes = $logsController->index(Request::create('GET', '/admin/logs?tab=errors', ['tab' => 'errors']));
assertSame(403, $viewerErrorsRes->statusCode(), 'Viewer recebe 403 ao tentar acessar aba de erros');

// Admin acessando abas de logs, configurações e Mini SQL
$currentUserBox->user = $adminUser;
$adminLogsAudit = $logsController->index(Request::create('GET', '/admin/logs?tab=audit', ['tab' => 'audit']));
assertSame(200, $adminLogsAudit->statusCode(), 'Admin acessa logs de auditoria com sucesso');
assertTrue(str_contains($adminLogsAudit->body(), 'Minha API Platform'), 'LayoutView renderiza app_name dinâmico das configurações');

$adminSettingsRes = $settingsController->index(Request::create('GET', '/admin/settings'));
assertSame(200, $adminSettingsRes->statusCode(), 'Admin acessa página de configurações globais');
assertTrue(str_contains($adminSettingsRes->body(), 'blocked_php_functions'), 'SettingsView renderiza campos de configuração');

$adminSqlViewRes = $sqlController->show(Request::create('GET', '/admin/databases/1/sql'), ['id' => '1']);
assertSame(200, $adminSqlViewRes->statusCode(), 'Admin acessa tela do Mini Executor SQL');
assertTrue(str_contains($adminSqlViewRes->body(), 'confirm_execution'), 'SqlExecutorView exige confirmação explícita');

// DatabasesView: Mini SQL apenas para admin
$databasesView = new DatabasesView($security, $csrf, $layoutView);
$adminDbHtml = $databasesView->renderIndex($adminUser, $apiDbStore->findAllWithUsageCount());
$devDbHtml = $databasesView->renderIndex($devUser, $apiDbStore->findAllWithUsageCount());
assertTrue(str_contains($adminDbHtml, '/admin/databases/1/sql'), 'DatabasesView exibe botão Mini SQL para admin');
assertTrue(!str_contains($devDbHtml, '/admin/databases/1/sql'), 'DatabasesView oculta botão Mini SQL para developer');

// EndpointsView: API Tester visível para admin/developer e oculto para viewer
$endpointsView = new EndpointsView($security, $csrf, $layoutView);
$sampleEp = new ApiEndpoint(
    id: 1,
    path: '/api/v1/clients/{id}',
    description: 'Consulta cliente',
    apiDatabaseId: 1,
    isActive: true,
    createdAt: '2026-01-01 00:00:00',
    updatedAt: '2026-01-01 00:00:00',
    databaseName: 'API Clientes',
    methodCount: 1,
);
$sampleMethod = new ApiEndpointMethod(
    id: 10,
    endpointId: 1,
    httpMethod: 'POST',
    apiDatabaseId: null,
    requiresOAuth: true,
    requiredScope: 'write',
    defaultHeadersJson: '{"X-Version":"1"}',
    routineType: 'inline_code',
    isActive: true,
    createdAt: '2026-01-01 00:00:00',
    updatedAt: '2026-01-01 00:00:00',
);
$devRoutineHtml = $endpointsView->renderRoutine($devUser, $sampleEp, $sampleMethod, null, []);
$viewerRoutineHtml = $endpointsView->renderRoutine($viewerUser, $sampleEp, $sampleMethod, null, []);
assertTrue(str_contains($devRoutineHtml, 'data-api-tester'), 'EndpointsView renderiza API Tester para developer');
assertTrue(str_contains($devRoutineHtml, 'data-tester-param="id"'), 'API Tester cria campo para parâmetro dinâmico {id}');
assertTrue(!str_contains($viewerRoutineHtml, 'data-api-tester'), 'EndpointsView oculta API Tester para viewer');

// DocsController e DocsView
$endpointStoreFake = new class ($sampleEp, $sampleMethod) implements EndpointStoreInterface {
    public function __construct(private readonly ApiEndpoint $ep, private readonly ApiEndpointMethod $m) {}
    public function findAllEndpoints(): array { return [$this->ep]; }
    public function findAllActiveEndpoints(): array { return [$this->ep]; }
    public function findEndpointById(int $id): ?ApiEndpoint { return $this->ep; }
    public function existsEndpointByPath(string $path, ?int $excludeId = null): bool { return false; }
    public function createEndpoint(string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): int { return 1; }
    public function updateEndpoint(int $id, string $path, ?string $description, ?int $apiDatabaseId, bool $isActive): void {}
    public function setEndpointActive(int $id, bool $isActive): void {}
    public function deleteEndpoint(int $id): void {}
    public function findMethodsByEndpointId(int $endpointId): array { return [$this->m]; }
    public function findAllActiveMethods(): array { return [$this->m]; }
    public function findMethodById(int $methodId): ?ApiEndpointMethod { return $this->m; }
    public function existsMethod(int $endpointId, string $httpMethod, ?int $excludeMethodId = null): bool { return false; }
    public function createMethod(int $endpointId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): int { return 10; }
    public function updateMethod(int $methodId, string $httpMethod, ?int $apiDatabaseId, bool $requiresOAuth, ?string $requiredScope, ?string $defaultHeadersJson, string $routineType, bool $isActive): void {}
    public function setMethodRoutineType(int $methodId, string $routineType): void {}
    public function deleteMethod(int $methodId): void {}
    public function findRoutinesByMethodId(int $methodId): array { return []; }
    public function findActiveRoutineByMethodId(int $methodId): ?ApiRoutine { return null; }
    public function findRoutineById(int $routineId): ?ApiRoutine { return null; }
    public function getNextRoutineVersion(int $methodId): int { return 1; }
    public function createRoutineVersion(int $methodId, int $version, ?string $sourceCode, ?string $scriptPath, ?int $createdBy): int { return 1; }
    public function activateRoutineVersion(int $methodId, int $routineId): bool { return true; }
    public function recordApiRequestLog(?int $endpointId, string $path, string $httpMethod, string $ipAddress, int $httpStatus, int $durationMs, ?int $oauthClientId): void {}
};

$docsController = new DocsController(
    authProvider: $currentUserBox,
    endpointStore: $endpointStoreFake,
    settingsService: $settingsService,
    docsView: new DocsView($security, $csrf, $layoutView),
    session: $session,
    appUrl: $config->appUrl,
);

$rawCurl = DocsController::buildCurlExample($config->appUrl, $sampleEp, $sampleMethod);
assertTrue(str_contains($rawCurl, "curl -X POST 'https://api.exemplo.com/api/v1/clients/123'"), 'DocsController gera exemplo curl com URL base e parâmetro substituído');

$currentUserBox->user = $viewerUser;
$viewerDocsRes = $docsController->index(Request::create('GET', '/admin/docs'));
assertSame(200, $viewerDocsRes->statusCode(), 'Viewer acessa Documentação Dinâmica da API');
assertTrue(str_contains($viewerDocsRes->body(), 'https://api.exemplo.com/api/v1/clients/123'), 'DocsView renderiza exemplo curl escapado com segurança');
assertTrue(str_contains($viewerDocsRes->body(), 'Authorization: Bearer SEU_ACCESS_TOKEN'), 'DocsView inclui header Bearer para métodos protegidos por OAuth2');
assertTrue(!str_contains($viewerDocsRes->body(), 'Testar no API Tester'), 'DocsView oculta link do API Tester para viewer');

$currentUserBox->user = $devUser;
$devDocsRes = $docsController->index(Request::create('GET', '/admin/docs'));
assertTrue(str_contains($devDocsRes->body(), 'Testar no API Tester'), 'DocsView exibe link do API Tester para developer');

// Limpeza de arquivos temporários
foreach (glob($tmpLogsDir . '/*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($tmpLogsDir);

echo "\nResumo Ciclo 7: {$passed} passaram, {$failed} falharam.\n";
exit($failed > 0 ? 1 : 0);
