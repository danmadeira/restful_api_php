<?php

declare(strict_types=1);

use App\Controllers\UsersController;
use App\Core\Autoloader;
use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;
use App\Middleware\RoleMiddleware;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Models\UserStoreInterface;
use App\Services\AuthProviderInterface;
use App\Services\PasswordService;
use App\Services\UserManagementService;
use App\Views\Dashboard\DashboardView;
use App\Views\Layout\Alerts;
use App\Views\Layout\Footer;
use App\Views\Layout\Header;
use App\Views\Layout\LayoutView;
use App\Views\Layout\Sidebar;
use App\Views\Users\UsersView;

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

// Doubles em memória para testes determinísticos
$userStore = new class () implements UserStoreInterface {
    /** @var array<int, User> */
    private array $items = [];
    private int $nextId = 1;

    public function findById(int $id): ?User
    {
        return $this->items[$id] ?? null;
    }

    public function findAll(): array
    {
        return array_values($this->items);
    }

    public function countActiveAdmins(): int
    {
        $count = 0;
        foreach ($this->items as $u) {
            if ($u->role === UserRole::Admin && $u->isActive) {
                $count++;
            }
        }

        return $count;
    }

    public function existsByUsername(string $username, ?int $excludeUserId = null): bool
    {
        $target = trim($username);
        foreach ($this->items as $u) {
            if ($excludeUserId !== null && $u->id === $excludeUserId) {
                continue;
            }
            if ($u->username === $target) {
                return true;
            }
        }

        return false;
    }

    public function existsByEmail(string $email, ?int $excludeUserId = null): bool
    {
        $target = strtolower(trim($email));
        foreach ($this->items as $u) {
            if ($excludeUserId !== null && $u->id === $excludeUserId) {
                continue;
            }
            if (strtolower($u->email) === $target) {
                return true;
            }
        }

        return false;
    }

    public function create(
        string $name,
        string $username,
        string $email,
        string $passwordHash,
        UserRole $role,
        bool $isActive = true,
    ): int {
        $id = $this->nextId++;
        $now = gmdate('Y-m-d H:i:s');
        $this->items[$id] = new User($id, $name, $username, strtolower($email), $passwordHash, $role, $isActive, $now, $now);

        return $id;
    }

    public function update(int $userId, string $name, string $username, string $email, UserRole $role, bool $isActive): void
    {
        $existing = $this->items[$userId];
        $this->items[$userId] = new User(
            $userId,
            $name,
            $username,
            strtolower($email),
            $existing->passwordHash,
            $role,
            $isActive,
            $existing->createdAt,
            gmdate('Y-m-d H:i:s')
        );
    }

    public function updatePassword(int $userId, string $newPasswordHash): void
    {
        $existing = $this->items[$userId];
        $this->items[$userId] = new User(
            $userId,
            $existing->name,
            $existing->username,
            $existing->email,
            $newPasswordHash,
            $existing->role,
            $existing->isActive,
            $existing->createdAt,
            gmdate('Y-m-d H:i:s')
        );
    }

    public function setActive(int $userId, bool $isActive): void
    {
        $existing = $this->items[$userId];
        $this->items[$userId] = new User(
            $userId,
            $existing->name,
            $existing->username,
            $existing->email,
            $existing->passwordHash,
            $existing->role,
            $isActive,
            $existing->createdAt,
            gmdate('Y-m-d H:i:s')
        );
    }

    public function delete(int $userId): void
    {
        unset($this->items[$userId]);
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

$passwordService = new PasswordService();
$logger = new Logger(sys_get_temp_dir());
$service = new UserManagementService($userStore, $passwordService, $auditRecorder, $logger);

// Seed primeiro admin
$admin1Id = $userStore->create(
    'Admin Principal',
    'admin',
    'admin@example.com',
    $passwordService->hash('AdminPass#123'),
    UserRole::Admin,
    true
);
$admin1 = $userStore->findById($admin1Id);
assertTrue($admin1 instanceof User, 'Seed do primeiro admin criado');

// 1. Criação de usuário e validações
$dupUser = $service->createUser($admin1, 'Outro', 'admin', 'novo@example.com', 'Senha1234', 'Senha1234', 'developer', true, '127.0.0.1');
assertTrue(!$dupUser['success'], 'UserManagementService rejeita username duplicado');

$dupEmail = $service->createUser($admin1, 'Outro', 'dev1', 'ADMIN@example.com', 'Senha1234', 'Senha1234', 'developer', true, '127.0.0.1');
assertTrue(!$dupEmail['success'], 'UserManagementService rejeita e-mail duplicado (case-insensitive)');

$createdDev = $service->createUser($admin1, 'Dev Silva', 'dev1', 'dev1@example.com', 'DevPass#2026', 'DevPass#2026', 'developer', true, '127.0.0.1');
assertTrue($createdDev['success'] && is_int($createdDev['userId']), 'UserManagementService cria usuário developer');
$devUser = $userStore->findById((int) $createdDev['userId']);
assertTrue($devUser !== null && $passwordService->verify('DevPass#2026', $devUser->passwordHash), 'UserManagementService armazena senha com hash seguro');

// 2. Proteções do próprio usuário e do último admin ativo
$selfDelete = $service->deleteUser($admin1, $admin1->id, '127.0.0.1');
assertTrue(!$selfDelete['success'], 'Bloqueia auto-exclusão do usuário logado');

$selfToggle = $service->toggleStatus($admin1, $admin1->id, '127.0.0.1');
assertTrue(!$selfToggle['success'], 'Bloqueia auto-desativação via toggleStatus');

$selfDeactivateUpdate = $service->updateUser($admin1, $admin1->id, 'Admin', 'admin', 'admin@example.com', 'admin', false, '127.0.0.1');
assertTrue(!$selfDeactivateUpdate['success'], 'Bloqueia auto-desativação via updateUser');

$selfDemote = $service->updateUser($admin1, $admin1->id, 'Admin', 'admin', 'admin@example.com', 'developer', true, '127.0.0.1');
assertTrue(!$selfDemote['success'], 'Bloqueia auto-rebaixamento do próprio perfil admin');

// Simula outro ator tentando excluir o último admin ativo
$fakeSecondActor = new User(999, 'Outro Admin', 'admin2', 'admin2@example.com', 'x', UserRole::Admin, true, '', '');
$deleteLastAdmin = $service->deleteUser($fakeSecondActor, $admin1->id, '127.0.0.1');
assertTrue(!$deleteLastAdmin['success'], 'Bloqueia exclusão do último administrador ativo');

$deactivateLastAdmin = $service->toggleStatus($fakeSecondActor, $admin1->id, '127.0.0.1');
assertTrue(!$deactivateLastAdmin['success'], 'Bloqueia desativação do último administrador ativo');

// Cria segundo admin real e testa alternância/exclusão quando há >= 2 admins ativos
$createdAdmin2 = $service->createUser($admin1, 'Admin Dois', 'admin2', 'admin2@example.com', 'AdminTwo#26', 'AdminTwo#26', 'admin', true, '127.0.0.1');
assertTrue($createdAdmin2['success'], 'Cria segundo administrador ativo');
$admin2Id = (int) $createdAdmin2['userId'];

$toggleAdmin2 = $service->toggleStatus($admin1, $admin2Id, '127.0.0.1');
assertTrue($toggleAdmin2['success'] && $toggleAdmin2['newStatus'] === false, 'Permite desativar segundo admin quando há outro ativo');

$deleteAdmin2 = $service->deleteUser($admin1, $admin2Id, '127.0.0.1');
assertTrue($deleteAdmin2['success'], 'Permite excluir segundo admin sem violar regra do último admin');

// 3. Reset de senha pelo admin e garantia de zero senha em audit_logs
$selfReset = $service->resetPassword($admin1, $admin1->id, 'NovaSenha#999', 'NovaSenha#999', '127.0.0.1');
assertTrue(!$selfReset['success'], 'Bloqueia auto-redefinição de senha via resetPassword (exige /admin/profile/password)');

$resetFail = $service->resetPassword($admin1, (int) $createdDev['userId'], 'curta', 'curta', '127.0.0.1');
assertTrue(!$resetFail['success'], 'Reset de senha rejeita senha curta');

$resetOk = $service->resetPassword($admin1, (int) $createdDev['userId'], 'NovaSenha#999', 'NovaSenha#999', '127.0.0.1');
assertTrue($resetOk['success'], 'Reset de senha pelo admin atualiza hash com sucesso');
$devAfterReset = $userStore->findById((int) $createdDev['userId']);
assertTrue($devAfterReset !== null && $passwordService->verify('NovaSenha#999', $devAfterReset->passwordHash), 'Nova senha redefinida passa na verificação');

$auditEncoded = json_encode($auditRecorder->events) ?: '';
assertTrue(str_contains($auditEncoded, 'user.password_reset'), 'Reset de senha grava evento user.password_reset em audit_logs');
assertTrue(!str_contains($auditEncoded, 'NovaSenha#999') && !str_contains($auditEncoded, 'DevPass#2026'), 'Audit logs nunca registram senhas em texto claro');

// 4. Views: DashboardView & UsersView (echo puro, RBAC, escape XSS, zero inline)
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

$dashboardView = new DashboardView($security, $csrf, $layoutView);
$metrics = [
    'active_endpoints' => 4,
    'active_methods' => 9,
    'active_oauth_clients' => 2,
    'active_databases' => 1,
    'active_users' => 2,
    'requests_24h_total' => 120,
    'requests_24h_success' => 115,
    'requests_24h_error' => 5,
];
$auditSample = [[
    'id' => 1,
    'action' => 'user.created',
    'entity_type' => 'user',
    'entity_id' => '2',
    'ip_address' => '127.0.0.1',
    'created_at' => '2026-12-27 10:00:00',
    'actor_name' => 'admin<script>x()</script>',
]];

$adminDashHtml = $dashboardView->renderDashboard($admin1, $metrics, $auditSample);
assertTrue(str_contains($adminDashHtml, 'Últimos Eventos de Auditoria'), 'DashboardView exibe auditoria para admin');
assertTrue(!str_contains($adminDashHtml, '<script>x()</script>'), 'DashboardView escapa XSS em eventos de auditoria');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $adminDashHtml) !== 1, 'DashboardView não possui JS/CSS inline');

$viewerUser = new User(50, 'Viewer', 'viewer', 'viewer@example.com', 'h', UserRole::Viewer, true, '', '');
$viewerDashHtml = $dashboardView->renderDashboard($viewerUser, $metrics, $auditSample);
assertTrue(!str_contains($viewerDashHtml, 'Últimos Eventos de Auditoria'), 'DashboardView oculta auditoria para viewer');

$usersView = new UsersView($security, $csrf, $layoutView);
$xssUser = new User(77, 'João <img src=x onerror=alert(1)>', 'joao_xss', 'joao@example.com', 'h', UserRole::Developer, true, '', '');
$usersIndexHtml = $usersView->renderIndex($admin1, [$admin1, $xssUser]);
assertTrue(!str_contains($usersIndexHtml, '<img src=x'), 'UsersView escapa XSS na listagem');
assertTrue(str_contains($usersIndexHtml, 'data-confirm='), 'UsersView usa data-confirm declarativo no botão Excluir');
assertTrue(str_contains($usersIndexHtml, 'name="_csrf_token"'), 'UsersView inclui token CSRF nos formulários POST');
assertTrue(!str_contains($usersIndexHtml, '/admin/users/' . $admin1->id . '/delete'), 'UsersView oculta botão de exclusão para o próprio usuário logado');
assertTrue(!str_contains($usersIndexHtml, '/admin/users/' . $admin1->id . '/reset-password'), 'UsersView substitui Redefinir Senha por Alterar Minha Senha na própria linha');
assertTrue(str_contains($usersIndexHtml, '/admin/profile/password'), 'UsersView aponta própria linha para /admin/profile/password');
assertTrue(preg_match('/\s(onclick|onsubmit|style)\s*=/i', $usersIndexHtml) !== 1, 'UsersView não possui JS/CSS inline');

// 4b. Tratamento gracioso de PDOException 23000 (corrida de UNIQUE constraint)
$duplicateThrowingStore = new class () implements UserStoreInterface {
    public function findById(int $id): ?User { return null; }
    public function findAll(): array { return []; }
    public function countActiveAdmins(): int { return 1; }
    public function existsByUsername(string $username, ?int $excludeUserId = null): bool { return false; }
    public function existsByEmail(string $email, ?int $excludeUserId = null): bool { return false; }
    public function create(string $name, string $username, string $email, string $passwordHash, UserRole $role, bool $isActive = true): int
    {
        throw new PDOException('Duplicate entry', 23000);
    }
    public function update(int $userId, string $name, string $username, string $email, UserRole $role, bool $isActive): void {}
    public function updatePassword(int $userId, string $newPasswordHash): void {}
    public function setActive(int $userId, bool $isActive): void {}
    public function delete(int $userId): void {}
};
$raceService = new UserManagementService($duplicateThrowingStore, $passwordService, $auditRecorder, $logger);
$raceResult = $raceService->createUser($admin1, 'Corrida', 'race_user', 'race@example.com', 'SenhaForte#1', 'SenhaForte#1', 'developer', true, '127.0.0.1');
assertTrue(!$raceResult['success'] && count($raceResult['errors']) === 1, 'UserManagementService converte PDOException 23000 em erro de validação amigável');

// 5. RBAC via Router + UsersController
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

$adminController = new UsersController($makeProvider($admin1), $service, $usersView, $session);
$devRouter = new Router();
$devRouter->get('/admin/users', $adminController->index(...), [new RoleMiddleware($makeProvider($devUser), [UserRole::Admin])]);
$devDenied = $devRouter->dispatch(Request::create('GET', '/admin/users'));
assertSame(403, $devDenied->statusCode(), 'Rota /admin/users bloqueia developer com HTTP 403');

$adminRouter = new Router();
$adminRouter->get('/admin/users', $adminController->index(...), [new RoleMiddleware($makeProvider($admin1), [UserRole::Admin])]);
$adminRouter->get('/admin/users/{id}/edit', $adminController->edit(...), [new RoleMiddleware($makeProvider($admin1), [UserRole::Admin])]);
$adminOk = $adminRouter->dispatch(Request::create('GET', '/admin/users'));
assertSame(200, $adminOk->statusCode(), 'Rota /admin/users retorna HTTP 200 para admin');

$invalidIdRes = $adminRouter->dispatch(Request::create('GET', '/admin/users/abc/edit'));
assertSame(302, $invalidIdRes->statusCode(), 'UsersController trata {id} não numérico redirecionando com segurança');

echo sprintf("\nResumo Ciclo 3: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
