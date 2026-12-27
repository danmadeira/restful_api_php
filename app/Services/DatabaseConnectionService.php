<?php

declare(strict_types=1);

namespace App\Services;

use App\Config\AppConfig;
use App\Core\Crypto;
use App\Core\Logger;
use App\Core\Security;
use App\Models\ApiDatabase;
use App\Models\ApiDatabaseStoreInterface;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use PDO;
use PDOException;
use RuntimeException;
use Throwable;

final readonly class DatabaseConnectionService
{
    /** @var array<string, string> */
    public const array ALLOWED_CHARSETS = [
        'utf8mb4' => 'utf8mb4_unicode_ci',
        'utf8' => 'utf8_unicode_ci',
        'latin1' => 'latin1_swedish_ci',
    ];

    public function __construct(
        private ApiDatabaseStoreInterface $store,
        private DatabaseConnectorInterface $connector,
        private ?Crypto $crypto,
        private Security $security,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
        private AppConfig $config,
    ) {
    }

    /**
     * @return list<ApiDatabase>
     */
    public function listAll(): array
    {
        return $this->store->findAllWithUsageCount();
    }

    public function findById(int $id): ?ApiDatabase
    {
        if ($id <= 0) {
            return null;
        }

        return $this->store->findById($id);
    }

    /**
     * @return array{
     *     success: bool,
     *     errors: list<string>,
     *     databaseId: ?int,
     *     fallbackRequired: bool,
     *     fallbackSql: ?string,
     *     createdOnServer: bool
     * }
     */
    public function createDatabase(
        User $actor,
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $plainPassword,
        string $charset,
        bool $isActive,
        bool $attemptAutoCreate,
        string $clientIp,
    ): array {
        $errors = $this->validateFields($name, $host, $port, $databaseName, $username, $charset, excludeId: null);
        if ($errors !== []) {
            return [
                'success' => false,
                'errors' => $errors,
                'databaseId' => null,
                'fallbackRequired' => false,
                'fallbackSql' => null,
                'createdOnServer' => false,
            ];
        }

        $trimmedDbName = trim($databaseName);
        $trimmedCharset = trim($charset);
        $createdOnServer = false;

        if ($attemptAutoCreate) {
            $createAttempt = $this->attemptCreateOnServer(
                host: trim($host),
                port: $port,
                databaseName: $trimmedDbName,
                username: trim($username),
                plainPassword: $plainPassword,
                charset: $trimmedCharset,
            );

            if (!$createAttempt['success']) {
                $this->safeAudit(
                    userId: $actor->id,
                    action: 'database.create_fallback',
                    entityId: null,
                    details: [
                        'name' => trim($name),
                        'database_name' => $trimmedDbName,
                        'host' => trim($host),
                    ],
                    ipAddress: $clientIp,
                );

                return [
                    'success' => false,
                    'errors' => [$createAttempt['message']],
                    'databaseId' => null,
                    'fallbackRequired' => true,
                    'fallbackSql' => $createAttempt['fallbackSql'],
                    'createdOnServer' => false,
                ];
            }

            $createdOnServer = true;
        }

        $encryptedPassword = $this->requireCrypto()->encrypt($plainPassword);

        try {
            $newId = $this->store->create(
                name: trim($name),
                host: trim($host),
                port: $port,
                databaseName: $trimmedDbName,
                username: trim($username),
                passwordEncrypted: $encryptedPassword,
                charset: $trimmedCharset,
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return [
                    'success' => false,
                    'errors' => ['Já existe uma conexão cadastrada com este nome.'],
                    'databaseId' => null,
                    'fallbackRequired' => false,
                    'fallbackSql' => null,
                    'createdOnServer' => $createdOnServer,
                ];
            }

            throw $e;
        }

        $this->safeAudit(
            userId: $actor->id,
            action: 'database.created',
            entityId: (string) $newId,
            details: [
                'name' => trim($name),
                'database_name' => $trimmedDbName,
                'host' => trim($host),
                'port' => $port,
                'auto_created' => $createdOnServer,
            ],
            ipAddress: $clientIp,
        );

        return [
            'success' => true,
            'errors' => [],
            'databaseId' => $newId,
            'fallbackRequired' => false,
            'fallbackSql' => null,
            'createdOnServer' => $createdOnServer,
        ];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function updateDatabase(
        User $actor,
        int $id,
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $newPlainPassword,
        bool $clearPassword,
        string $charset,
        bool $isActive,
        string $clientIp,
    ): array {
        $existing = $this->store->findById($id);
        if ($existing === null) {
            return ['success' => false, 'errors' => ['Conexão de banco de dados não encontrada.']];
        }

        $errors = $this->validateFields($name, $host, $port, $databaseName, $username, $charset, excludeId: $id);
        if ($clearPassword && $newPlainPassword !== '') {
            $errors[] = 'Não é possível informar uma nova senha e marcar "Definir senha vazia" ao mesmo tempo.';
        }

        if ($errors !== []) {
            return ['success' => false, 'errors' => $errors];
        }

        if ($clearPassword) {
            $passwordEncrypted = $this->requireCrypto()->encrypt('');
        } elseif ($newPlainPassword !== '') {
            $passwordEncrypted = $this->requireCrypto()->encrypt($newPlainPassword);
        } else {
            $passwordEncrypted = $existing->passwordEncrypted;
        }

        try {
            $this->store->update(
                id: $existing->id,
                name: trim($name),
                host: trim($host),
                port: $port,
                databaseName: trim($databaseName),
                username: trim($username),
                passwordEncrypted: $passwordEncrypted,
                charset: trim($charset),
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return ['success' => false, 'errors' => ['Já existe outra conexão cadastrada com este nome.']];
            }

            throw $e;
        }

        $this->safeAudit(
            userId: $actor->id,
            action: 'database.updated',
            entityId: (string) $existing->id,
            details: [
                'name' => trim($name),
                'database_name' => trim($databaseName),
                'host' => trim($host),
                'port' => $port,
                'is_active' => $isActive,
                'password_changed' => ($clearPassword || $newPlainPassword !== ''),
            ],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, message: string}
     */
    public function testSavedConnection(User $actor, int $id, string $clientIp): array
    {
        $db = $this->store->findById($id);
        if ($db === null) {
            return ['success' => false, 'message' => 'Conexão de banco de dados não encontrada.'];
        }

        try {
            $plainPassword = $this->requireCrypto()->decrypt($db->passwordEncrypted);
            $pdo = $this->connector->createConnection(
                host: $db->host,
                port: $db->port,
                databaseName: $db->databaseName,
                username: $db->username,
                password: $plainPassword,
                charset: $db->charset,
                timeoutSeconds: 5,
            );
            $pdo->query('SELECT 1');

            $this->safeAudit(
                userId: $actor->id,
                action: 'database.tested',
                entityId: (string) $db->id,
                details: ['name' => $db->name, 'result' => 'success'],
                ipAddress: $clientIp,
            );

            return [
                'success' => true,
                'message' => sprintf(
                    'Conexão "%s" (%s) testada com sucesso.',
                    $db->name,
                    $db->databaseName
                ),
            ];
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao testar conexão de banco de API', [
                'database_id' => $db->id,
                'name' => $db->name,
                'error' => $e->getMessage(),
            ]);

            $this->safeAudit(
                userId: $actor->id,
                action: 'database.tested',
                entityId: (string) $db->id,
                details: ['name' => $db->name, 'result' => 'failed'],
                ipAddress: $clientIp,
            );

            return [
                'success' => false,
                'message' => sprintf(
                    'Não foi possível conectar ao banco "%s" (%s). Verifique host, porta, nome do banco, usuário e senha.',
                    $db->name,
                    $db->databaseName
                ),
            ];
        }
    }

    /**
     * Abre uma conexão PDO ativa para uso da Engine REST (Ciclo 6).
     * Lança RuntimeException com código 503 caso o banco esteja desativado ou inacessível.
     */
    public function openActiveConnection(int $databaseId): PDO
    {
        $db = $this->store->findById($databaseId);
        if ($db === null || !$db->isActive) {
            throw new RuntimeException('O banco de dados vinculado a este endpoint está desativado ou indisponível.', 503);
        }

        try {
            $plainPassword = $this->requireCrypto()->decrypt($db->passwordEncrypted);

            return $this->connector->createConnection(
                host: $db->host,
                port: $db->port,
                databaseName: $db->databaseName,
                username: $db->username,
                password: $plainPassword,
                charset: $db->charset,
                timeoutSeconds: 5,
            );
        } catch (Throwable $e) {
            $this->logger->error('Falha ao abrir conexão PDO com banco da API', [
                'database_id' => $db->id,
                'name' => $db->name,
                'error' => $e->getMessage(),
            ]);

            throw new RuntimeException('Não foi possível conectar ao banco de dados vinculado.', 503, $e);
        }
    }

    /**
     * @return array{success: bool, error: ?string, newStatus: ?bool}
     */
    public function toggleStatus(User $actor, int $id, string $clientIp): array
    {
        $db = $this->store->findById($id);
        if ($db === null) {
            return ['success' => false, 'error' => 'Conexão de banco de dados não encontrada.', 'newStatus' => null];
        }

        $newStatus = !$db->isActive;
        $this->store->setActive($db->id, $newStatus);

        $this->safeAudit(
            userId: $actor->id,
            action: $newStatus ? 'database.activated' : 'database.deactivated',
            entityId: (string) $db->id,
            details: ['name' => $db->name, 'is_active' => $newStatus],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null, 'newStatus' => $newStatus];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function deleteDatabase(User $actor, int $id, string $clientIp): array
    {
        $db = $this->store->findById($id);
        if ($db === null) {
            return ['success' => false, 'error' => 'Conexão de banco de dados não encontrada.'];
        }

        $usage = $this->store->countUsage($db->id);
        if ($usage > 0) {
            return [
                'success' => false,
                'error' => sprintf(
                    'Não é possível excluir "%s": existem %d vínculo(s) ativo(s) em endpoints ou verbos HTTP. Remova os vínculos antes de excluir.',
                    $db->name,
                    $usage
                ),
            ];
        }

        try {
            $this->store->delete($db->id);
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return [
                    'success' => false,
                    'error' => sprintf(
                        'Não é possível excluir "%s" porque há endpoints ou verbos HTTP vinculados a esta conexão.',
                        $db->name
                    ),
                ];
            }

            throw $e;
        }

        $this->safeAudit(
            userId: $actor->id,
            action: 'database.deleted',
            entityId: (string) $db->id,
            details: ['name' => $db->name, 'database_name' => $db->databaseName],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null];
    }

    public function buildCreateDatabaseSql(string $databaseName, string $charset = 'utf8mb4'): string
    {
        $trimmedDb = trim($databaseName);
        if (!$this->security->isValidSqlIdentifier($trimmedDb)) {
            throw new RuntimeException('Nome de banco de dados inválido para geração de SQL.');
        }

        $safeCharset = array_key_exists($charset, self::ALLOWED_CHARSETS) ? $charset : 'utf8mb4';
        $collation = self::ALLOWED_CHARSETS[$safeCharset];

        return sprintf(
            'CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s;',
            $trimmedDb,
            $safeCharset,
            $collation
        );
    }

    /**
     * @return array{success: bool, message: string, fallbackSql: string}
     */
    private function attemptCreateOnServer(
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $plainPassword,
        string $charset,
    ): array {
        $sql = $this->buildCreateDatabaseSql($databaseName, $charset);

        try {
            $serverPdo = $this->connector->createServerConnection(
                host: $host,
                port: $port,
                username: $username,
                password: $plainPassword,
                charset: $charset,
                timeoutSeconds: 5,
            );
            $serverPdo->exec($sql);

            return [
                'success' => true,
                'message' => 'Banco criado ou verificado com sucesso no servidor.',
                'fallbackSql' => $sql,
            ];
        } catch (Throwable $e) {
            $this->logger->warning('Criação automática de banco falhou; acionando fallback manual', [
                'host' => $host,
                'port' => $port,
                'database_name' => $databaseName,
                'error' => $e->getMessage(),
            ]);

            return [
                'success' => false,
                'message' => 'Não foi possível criar o banco automaticamente (usuário sem privilégio CREATE DATABASE ou erro de conexão). Crie o banco manualmente usando as instruções abaixo e salve a conexão sem marcar a criação automática.',
                'fallbackSql' => $sql,
            ];
        }
    }

    /**
     * @return list<string>
     */
    private function validateFields(
        string $name,
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $charset,
        ?int $excludeId,
    ): array {
        $errors = [];

        $trimmedName = trim($name);
        if ($trimmedName === '' || mb_strlen($trimmedName, 'UTF-8') < 2 || mb_strlen($trimmedName, 'UTF-8') > 120) {
            $errors[] = 'Informe um nome amigável válido para a conexão (2 a 120 caracteres).';
        } elseif ($this->store->existsByName($trimmedName, $excludeId)) {
            $errors[] = 'Já existe uma conexão cadastrada com este nome.';
        }

        $trimmedHost = trim($host);
        if (preg_match('/^[a-zA-Z0-9._:-]{1,255}$/', $trimmedHost) !== 1) {
            $errors[] = 'Informe um host válido (ex.: 127.0.0.1, localhost ou domínio do servidor MariaDB/MySQL).';
        }

        if ($port < 1 || $port > 65535) {
            $errors[] = 'Informe uma porta TCP válida (entre 1 e 65535).';
        }

        $trimmedDbName = trim($databaseName);
        if (!$this->security->isValidSqlIdentifier($trimmedDbName)) {
            $errors[] = 'O nome do banco deve conter de 1 a 64 caracteres (apenas letras, números e sublinhado).';
        }

        $trimmedUser = trim($username);
        if ($trimmedUser === '' || strlen($trimmedUser) > 128) {
            $errors[] = 'Informe um usuário de banco de dados válido (máx. 128 caracteres).';
        }

        if (!array_key_exists(trim($charset), self::ALLOWED_CHARSETS)) {
            $errors[] = 'Charset não permitido. Selecione utf8mb4, utf8 ou latin1.';
        }

        if ($this->targetsMainBuilderDatabase($trimmedHost, $port, $trimmedDbName)) {
            $errors[] = 'Não é permitido cadastrar o banco principal do PHP RESTful API Builder como banco de dados de API. Utilize um banco separado.';
        }

        return $errors;
    }

    private function targetsMainBuilderDatabase(string $host, int $port, string $databaseName): bool
    {
        if ($this->config->dbName === '' || $databaseName === '') {
            return false;
        }

        if (strtolower($databaseName) !== strtolower($this->config->dbName)) {
            return false;
        }

        if ($port !== $this->config->dbPort) {
            return false;
        }

        return $this->normalizeHost($host) === $this->normalizeHost($this->config->dbHost);
    }

    private function normalizeHost(string $host): string
    {
        $normalized = strtolower(trim($host));

        if (in_array($normalized, ['localhost', '127.0.0.1', '::1'], true)) {
            return 'local';
        }

        return $normalized;
    }

    private function requireCrypto(): Crypto
    {
        if (!$this->crypto instanceof Crypto) {
            throw new RuntimeException('APP_ENCRYPTION_KEY inválida ou não configurada no .env.');
        }

        return $this->crypto;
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
            $this->auditLog->record($userId, $action, 'api_database', $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria de bancos de dados', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
