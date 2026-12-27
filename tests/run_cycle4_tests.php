<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Controllers\DatabasesController;
use App\Core\Autoloader;
use App\Core\Crypto;
use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\RoleMiddleware;
use App\Models\ApiDatabase;
use App\Models\ApiDatabaseStoreInterface;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Services\DatabaseConnectorInterface;
use App\Views\Databases\DatabasesView;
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

// Doubles em memória
$dbStore = new class () implements ApiDatabaseStoreInterface {
    /** @var array<int, ApiDatabase> */
    private array $items = [];
    /** @var array<int, int> */
    public array $usageMap = [];
    private int $nextId = 1;

    public function findAllWithUsageCount(): array
    {
        $list = [];
        foreach ($this->items as $item) {
            $list[] = new ApiDatabase(
                $item->id,
                $item->name,
                $item->host,
                $item->port,
                $item->databaseName,
                $item->username,
                $item->passwordEncrypted,
                $item->charset,
                $item->isActive,
                $item->createdAt,
                $item->updatedAt,
                $this->usageMap[$item->id] ?? 0
            );
        }

        return $list;
    }

    public function findById(int $id): ?ApiDatabase
    {
        $item = $this->items[$id] ?? null;
        if ($item === null) {
            return null;
        }

        return new ApiDatabase(
            $item->id,
            $item->name,
            $item->host,
            $item->port,
            $item->databaseName,
            $item->username,
            $item->passwordEncrypted,
            $item->charset,
            $item->isActive,
            $item->createdAt,
            $item->updatedAt,
            $this->usageMap[$item->id] ?? 0
        );
    }

    public function existsByName(string $name, ?int $excludeId = null): bool
    {
        foreach ($this->items as $item) {
            if ($excludeId !== null && $item->id === $excludeId) {
                continue;
            }
            if (strtolower($item->name) === strtolower(trim($name))) {
                return true;
            }
        }

        return false;
    }

    public function countUsage(int $id): int
    {
        return $this->usageMap[$id] ?? 0;
    }

    public function create(
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $passwordEncrypted,
        string $charset,
        bool $isActive,
    ): int {
        $id = $this->nextId++;
        $now = gmdate('Y-m-d H:i:s');
        $this->items[$id] = new ApiDatabase(
            $id,
            $name,
            $host,
            $port,
            $databaseName,
            $username,
            $passwordEncrypted,
            $charset,
            $isActive,
            $now,
            $now,
            0
        );

        return $id;
    }

    public function update(
        int $id,
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $passwordEncrypted,
        string $charset,
        bool $isActive,
    ): void {
        $old = $this->items[$id];
        $this->items[$id] = new ApiDatabase(
            $id,
            $name,
            $host,
            $port,
            $databaseName,
            $username,
            $passwordEncrypted,
            $charset,
            $isActive,
            $old->createdAt,
            gmdate('Y-m-d H:i:s'),
            $this->usageMap[$id] ?? 0
        );
    }

    public function setActive(int $id, bool $isActive): void
    {
        $old = $this->items[$id];
        $this->items[$id] = new ApiDatabase(
            $id,
            $old->name,
            $old->host,
            $old->port,
            $old->databaseName,
            $old->username,
            $old->passwordEncrypted,
            $old->charset,
            $isActive,
            $old->createdAt,
            gmdate('Y-m-d H:i:s'),
            $this->usageMap[$id] ?? 0
        );
    }

    public function delete(int $id): void
    {
        unset($this->items[$id]);
    }
};

$fakePdoFactory = static function (array &$executedSql): PDO {
    return new class ($executedSql) extends PDO {
        /** @var list<string> */
        private array $log;

        /**
         * @param list<string> $log
         */
        public function __construct(array &$log)
        {
            parent::__construct('sqlite::memory:');
            $this->log = &$log;
        }

        public function exec(string $statement): int|false
        {
            $this->log[] = $statement;
            return 0;
        }
    };
};

$executedSql = [];
$connector = new class ($fakePdoFactory, $executedSql) implements DatabaseConnectorInterface {
    public bool $failServerCreate = false;
    public bool $failConnect = false;
    public ?string $lastConnectedPassword = null;

    /** @var callable */
    private $pdoFactory;

    /** @var list<string> */
    private array $executedSql;

    /**
     * @param list<string> $executedSql
     */
    public function __construct(callable $pdoFactory, array &$executedSql)
    {
        $this->pdoFactory = $pdoFactory;
        $this->executedSql = &$executedSql;
    }

    public function createConnection(
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
        bool $forceUtc = false,
    ): PDO {
        $this->lastConnectedPassword = $password;
        if ($this->failConnect) {
            throw new PDOException('SQLSTATE[HY000] [1045] Access denied');
        }

        return ($this->pdoFactory)($this->executedSql);
    }

    public function createServerConnection(
        string $host,
        int $port,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
    ): PDO {
        $this->lastConnectedPassword = $password;
        if ($this->failServerCreate) {
            throw new PDOException('SQLSTATE[42000] Access denied for CREATE DATABASE');
        }

        return ($this->pdoFactory)($this->executedSql);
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
            'entity_type' => $entityType,
            'entity_id' => $entityId,
            'details' => $details,
            'ip' => $ipAddress,
        ];
    }
};

$crypto = new Crypto(Crypto::generateHexKey());
$security = new Security();
$logger = new Logger(sys_get_temp_dir());
$mainConfig = AppConfig::fromEnv([
    'DB_HOST' => '127.0.0.1',
    'DB_PORT' => '3306',
    'DB_NAME' => 'api_builder_db',
], $basePath);
$service = new DatabaseConnectionService($dbStore, $connector, $crypto, $security, $auditRecorder, $logger, $mainConfig);

$devUser = new User(2, 'Dev', 'dev', 'dev@example.com', 'h', UserRole::Developer, true, '', '');
$viewerUser = new User(3, 'Viewer', 'viewer', 'viewer@example.com', 'h', UserRole::Viewer, true, '', '');

// 1. Validações anti-SQLi e campos inválidos
$sqliRes = $service->createDatabase($devUser, 'Banco Malicioso', '127.0.0.1', 3306, 'db; DROP TABLE users;--', 'root', 'pw', 'utf8mb4', true, true, '127.0.0.1');
assertTrue(!$sqliRes['success'], 'Rejeita database_name com tentativa de SQL Injection');

$badCharsetRes = $service->createDatabase($devUser, 'Banco Charset', '127.0.0.1', 3306, 'api_ok', 'root', 'pw', 'utf8;evil', true, false, '127.0.0.1');
assertTrue(!$badCharsetRes['success'], 'Rejeita charset fora da whitelist');

$badPortRes = $service->createDatabase($devUser, 'Banco Porta', '127.0.0.1', 70000, 'api_ok', 'root', 'pw', 'utf8mb4', true, false, '127.0.0.1');
assertTrue(!$badPortRes['success'], 'Rejeita porta TCP inválida (> 65535)');

$mainDbBlockRes = $service->createDatabase($devUser, 'Banco Proibido', 'localhost', 3306, 'API_BUILDER_DB', 'root', 'pw', 'utf8mb4', true, false, '127.0.0.1');
assertTrue(!$mainDbBlockRes['success'], 'Bloqueia cadastro do próprio banco principal do Builder (localhost == 127.0.0.1)');

// 2. Fallback obrigatório quando usuário não possui privilégio CREATE DATABASE
$connector->failServerCreate = true;
$fallbackRes = $service->createDatabase($devUser, 'Banco Compartilhado', '127.0.0.1', 3306, 'api_crm_2026', 'u_cpanel', 'SenhaSecreta#44', 'utf8mb4', true, true, '127.0.0.1');
assertTrue(!$fallbackRes['success'] && $fallbackRes['fallbackRequired'] === true, 'Aciona fallbackRequired quando CREATE DATABASE falha por privilégio');
assertSame(
    'CREATE DATABASE IF NOT EXISTS `api_crm_2026` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;',
    $fallbackRes['fallbackSql'],
    'Fallback retorna comando SQL seguro pronto para criação manual'
);

// 3. Criação automática com privilégio + criptografia AES-256-GCM
$connector->failServerCreate = false;
$autoCreateRes = $service->createDatabase($devUser, 'Banco CRM', '127.0.0.1', 3306, 'api_crm_2026', 'root', 'SenhaSecreta#44', 'utf8mb4', true, true, '127.0.0.1');
assertTrue($autoCreateRes['success'] && $autoCreateRes['createdOnServer'] === true, 'Cria banco automaticamente quando há privilégio e salva conexão');
assertSame(
    'CREATE DATABASE IF NOT EXISTS `api_crm_2026` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;',
    $executedSql[0] ?? null,
    'Executa instrução CREATE DATABASE validada com charset e collation'
);

$savedDb = $dbStore->findById((int) $autoCreateRes['databaseId']);
assertTrue($savedDb !== null, 'Conexão salva recuperável no repositório');
assertTrue($savedDb->passwordEncrypted !== 'SenhaSecreta#44', 'Senha armazenada criptografada (nunca em texto claro)');
assertSame('SenhaSecreta#44', $crypto->decrypt($savedDb->passwordEncrypted), 'Senha armazenada descriptografa corretamente via AES-256-GCM');

// Nome duplicado
$dupName = $service->createDatabase($devUser, 'Banco CRM', '127.0.0.1', 3306, 'api_outro', 'root', 'x', 'utf8mb4', true, false, '127.0.0.1');
assertTrue(!$dupName['success'], 'Rejeita nome amigável duplicado');

// 4. Edição preservando senha atual quando campo fica vazio
$keepPassRes = $service->updateDatabase($devUser, $savedDb->id, 'Banco CRM Prod', '127.0.0.1', 3306, 'api_crm_2026', 'root', '', false, 'utf8mb4', true, '127.0.0.1');
assertTrue($keepPassRes['success'], 'Edita conexão mantendo senha atual quando campo fica em branco');
$afterKeepPass = $dbStore->findById($savedDb->id);
assertSame('SenhaSecreta#44', $crypto->decrypt($afterKeepPass->passwordEncrypted), 'Senha anterior preservada intacta após edição sem nova senha');

$changePassRes = $service->updateDatabase($devUser, $savedDb->id, 'Banco CRM Prod', '127.0.0.1', 3306, 'api_crm_2026', 'root', 'NovaSenhaDb#99', false, 'utf8mb4', true, '127.0.0.1');
assertTrue($changePassRes['success'], 'Atualiza senha criptografada quando informada');
$afterChangePass = $dbStore->findById($savedDb->id);
assertSame('NovaSenhaDb#99', $crypto->decrypt($afterChangePass->passwordEncrypted), 'Nova senha descriptografa corretamente');

$conflictPassRes = $service->updateDatabase($devUser, $savedDb->id, 'Banco CRM Prod', '127.0.0.1', 3306, 'api_crm_2026', 'root', 'OutraSenha', true, 'utf8mb4', true, '127.0.0.1');
assertTrue(!$conflictPassRes['success'], 'Rejeita conflito entre nova senha e clear_password simultâneos');

// 5. Teste de conexão (sucesso e falha amigável)
$testOk = $service->testSavedConnection($devUser, $savedDb->id, '127.0.0.1');
assertTrue($testOk['success'], 'testSavedConnection retorna sucesso com banco acessível');
assertSame('NovaSenhaDb#99', $connector->lastConnectedPassword, 'testSavedConnection descriptografa e repassa a senha correta ao PDO');

$connector->failConnect = true;
$testFail = $service->testSavedConnection($devUser, $savedDb->id, '127.0.0.1');
assertTrue(!$testFail['success'] && !str_contains($testFail['message'], 'NovaSenhaDb#99'), 'testSavedConnection retorna erro amigável sem vazar a senha');
$connector->failConnect = false;

// 6. openActiveConnection (ativo vs desativado -> 503)
$activePdo = $service->openActiveConnection($savedDb->id);
assertTrue($activePdo instanceof PDO, 'openActiveConnection retorna PDO quando banco está ativo');

$toggleOff = $service->toggleStatus($devUser, $savedDb->id, '127.0.0.1');
assertTrue($toggleOff['success'] && $toggleOff['newStatus'] === false, 'toggleStatus desativa conexão');

$threw503 = false;
try {
    $service->openActiveConnection($savedDb->id);
} catch (RuntimeException $e) {
    $threw503 = ($e->getCode() === 503);
}
assertTrue($threw503, 'openActiveConnection lança exceção 503 quando banco está desativado');

// 7. Bloqueio de exclusão em uso (ON DELETE RESTRICT) + exclusão livre
$dbStore->usageMap[$savedDb->id] = 3;
$delBlocked = $service->deleteDatabase($devUser, $savedDb->id, '127.0.0.1');
assertTrue(!$delBlocked['success'] && str_contains((string) $delBlocked['error'], '3 vínculo(s)'), 'Bloqueia exclusão amigavelmente quando banco possui endpoints/verbos vinculados');

$dbStore->usageMap[$savedDb->id] = 0;
$delOk = $service->deleteDatabase($devUser, $savedDb->id, '127.0.0.1');
assertTrue($delOk['success'], 'Permite excluir conexão sem vínculos');

// 8. Auditoria sem senhas
$auditJson = json_encode($auditRecorder->events) ?: '';
assertTrue(!str_contains($auditJson, 'SenhaSecreta#44') && !str_contains($auditJson, 'NovaSenhaDb#99'), 'Audit logs nunca registram senhas de bancos das APIs');

// 9. DatabasesView (XSS, zero inline, fallback, CSRF, RBAC)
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
$databasesView = new DatabasesView($security, $csrf, $layoutView);

$xssDb = new ApiDatabase(10, 'DB <script>x()</script>', '127.0.0.1', 3306, 'api_db', 'u', 'enc', 'utf8mb4', true, '', '', 2);
$indexHtml = $databasesView->renderIndex($devUser, [$xssDb]);
assertTrue(!str_contains($indexHtml, '<script>x()</script>'), 'DatabasesView escapa XSS no nome da conexão');
assertTrue(str_contains($indexHtml, '/admin/databases/10/test'), 'DatabasesView inclui botão Testar Conexão via POST');
assertTrue(str_contains($indexHtml, 'Em uso') && !str_contains($indexHtml, '/admin/databases/10/delete'), 'DatabasesView oculta botão Excluir quando banco está em uso');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $indexHtml) !== 1, 'DatabasesView (index) não contém JS/CSS inline');

$formHtml = $databasesView->renderForm($devUser, null, ['name' => '"><svg>', 'database_name' => 'bad db;'], [], [], false, null);
assertTrue(!str_contains($formHtml, '"><svg>'), 'DatabasesView escapa XSS nos dados do formulário');
assertTrue(str_contains($formHtml, '`minha_api_db`'), 'DatabasesView usa placeholder seguro no exemplo SQL quando database_name é inválido');
assertTrue(str_contains($formHtml, 'Fallback Manual') && str_contains($formHtml, 'cPanel'), 'DatabasesView exibe instruções de fallback manual');
assertTrue(str_contains($formHtml, 'name="_csrf_token"'), 'DatabasesView inclui token CSRF no formulário');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $formHtml) !== 1, 'DatabasesView (form) não contém JS/CSS inline');

// RBAC: viewer bloqueado com 403, developer permitido com 200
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

$controller = new DatabasesController($makeProvider($devUser), $service, $databasesView, $session);
$viewerRouter = new Router();
$viewerRouter->get('/admin/databases', $controller->index(...), [new RoleMiddleware($makeProvider($viewerUser), [UserRole::Admin, UserRole::Developer])]);
assertSame(403, $viewerRouter->dispatch(Request::create('GET', '/admin/databases'))->statusCode(), 'Rota /admin/databases bloqueia viewer com HTTP 403');

$devRouter = new Router();
$devRouter->get('/admin/databases', $controller->index(...), [new RoleMiddleware($makeProvider($devUser), [UserRole::Admin, UserRole::Developer])]);
assertSame(200, $devRouter->dispatch(Request::create('GET', '/admin/databases'))->statusCode(), 'Rota /admin/databases retorna HTTP 200 para developer');

echo sprintf("\nResumo Ciclo 4: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
