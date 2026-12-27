<?php

declare(strict_types=1);

namespace App\Services;

use App\Config\AppConfig;
use App\Core\Database;
use App\Core\EnvLoader;
use App\Core\Logger;
use App\Models\AuditLogRepository;
use App\Models\UserRepository;
use App\Models\UserRole;
use Throwable;

final readonly class InstallService
{
    /** @var list<string> */
    private const array REQUIRED_EXTENSIONS = [
        'pdo',
        'pdo_mysql',
        'openssl',
        'json',
        'mbstring',
        'fileinfo',
        'ctype',
        'tokenizer',
    ];

    /** @var list<string> */
    private const array REQUIRED_ENV_KEYS = [
        'APP_ENV',
        'APP_URL',
        'APP_ENCRYPTION_KEY',
        'DB_HOST',
        'DB_NAME',
        'DB_USER',
    ];

    public function __construct(
        private AppConfig $config,
        private EnvLoader $envLoader,
        private Database $database,
        private UserRepository $userRepository,
        private PasswordService $passwordService,
        private AuditLogRepository $auditLogRepository,
        private Logger $logger,
    ) {
    }

    public function isInstalled(): bool
    {
        if ($this->config->isInstalled()) {
            return true;
        }

        if ($this->config->dbName === '' || $this->config->dbUser === '') {
            return false;
        }

        try {
            return $this->userRepository->hasAnyUsers();
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * @return array{
     *     canInstall: bool,
     *     checks: list<array{label: string, passed: bool, detail: string}>,
     *     envExists: bool,
     *     encryptionKeyValid: bool,
     *     dbConnected: bool
     * }
     */
    public function runDiagnostics(): array
    {
        $checks = [];

        $phpOk = version_compare(PHP_VERSION, '8.4.0', '>=');
        $checks[] = [
            'label' => 'Versão do PHP (8.4+)',
            'passed' => $phpOk,
            'detail' => 'Versão atual: ' . PHP_VERSION,
        ];

        $missingExtensions = [];
        foreach (self::REQUIRED_EXTENSIONS as $ext) {
            if (!extension_loaded($ext)) {
                $missingExtensions[] = $ext;
            }
        }
        $checks[] = [
            'label' => 'Extensões PHP obrigatórias',
            'passed' => $missingExtensions === [],
            'detail' => $missingExtensions === []
                ? 'Todas as extensões carregadas (' . implode(', ', self::REQUIRED_EXTENSIONS) . ').'
                : 'Ausentes: ' . implode(', ', $missingExtensions),
        ];

        $envFilePath = $this->config->basePath . DIRECTORY_SEPARATOR . '.env';
        $envExists = is_file($envFilePath) && is_readable($envFilePath);
        $checks[] = [
            'label' => 'Arquivo .env na raiz do projeto',
            'passed' => $envExists,
            'detail' => $envExists
                ? 'Arquivo .env encontrado fora do public_html/.'
                : 'Crie manualmente o arquivo .env a partir do .env.example antes de prosseguir.',
        ];

        $missingEnvKeys = [];
        if ($envExists) {
            try {
                $envData = $this->envLoader->load($envFilePath);
                $missingEnvKeys = $this->envLoader->missingRequiredKeys($envData, self::REQUIRED_ENV_KEYS);
            } catch (Throwable $e) {
                $missingEnvKeys = ['ERRO DE SINTAXE NO .env'];
            }
        } else {
            $missingEnvKeys = self::REQUIRED_ENV_KEYS;
        }
        $checks[] = [
            'label' => 'Variáveis obrigatórias do .env',
            'passed' => $envExists && $missingEnvKeys === [],
            'detail' => ($envExists && $missingEnvKeys === [])
                ? 'Todas as variáveis obrigatórias estão preenchidas.'
                : 'Pendentes: ' . implode(', ', $missingEnvKeys),
        ];

        $encryptionKeyValid = $this->config->hasValidEncryptionKey();
        $checks[] = [
            'label' => 'Chave de criptografia (APP_ENCRYPTION_KEY)',
            'passed' => $encryptionKeyValid,
            'detail' => $encryptionKeyValid
                ? 'Chave hexadecimal de 64 caracteres válida (32 bytes).'
                : 'Defina exatamente 64 caracteres hexadecimais no .env.',
        ];

        $writableDirs = [
            $this->config->storagePath,
            $this->config->logsPath(),
            $this->config->scriptsPath(),
            $this->config->tempPath(),
        ];
        $notWritable = [];
        foreach ($writableDirs as $dir) {
            if (!is_dir($dir) || !is_writable($dir)) {
                $notWritable[] = basename($dir);
            }
        }
        $checks[] = [
            'label' => 'Permissões de escrita em storage/',
            'passed' => $notWritable === [],
            'detail' => $notWritable === []
                ? 'Diretórios storage/, logs/, scripts/ e temp/ graváveis.'
                : 'Sem permissão de escrita: ' . implode(', ', $notWritable),
        ];

        $installSqlPath = $this->config->basePath . DIRECTORY_SEPARATOR . 'database' . DIRECTORY_SEPARATOR . 'install.sql';
        $sqlExists = is_file($installSqlPath) && is_readable($installSqlPath);
        $checks[] = [
            'label' => 'Script database/install.sql',
            'passed' => $sqlExists,
            'detail' => $sqlExists ? 'Arquivo SQL encontrado.' : 'Arquivo database/install.sql ausente.',
        ];

        $dbConnected = false;
        $dbDetail = 'Aguardando configuração do .env.';
        if ($envExists && $missingEnvKeys === []) {
            try {
                $pdo = $this->database->getConnection();
                $pdo->query('SELECT 1');
                $dbConnected = true;
                $dbDetail = 'Conexão estabelecida com sucesso ao banco principal.';
            } catch (Throwable $e) {
                $this->logger->warning('Falha ao testar conexão durante diagnóstico de instalação', [
                    'error' => $e->getMessage(),
                ]);
                $dbDetail = 'Não foi possível conectar ao banco principal. Verifique DB_HOST, DB_PORT, DB_NAME, DB_USER e DB_PASS no .env.';
            }
        }
        $checks[] = [
            'label' => 'Conexão com o banco principal (MariaDB/MySQL)',
            'passed' => $dbConnected,
            'detail' => $dbDetail,
        ];

        $canInstall = true;
        foreach ($checks as $check) {
            if (!$check['passed']) {
                $canInstall = false;
                break;
            }
        }

        return [
            'canInstall' => $canInstall,
            'checks' => $checks,
            'envExists' => $envExists,
            'encryptionKeyValid' => $encryptionKeyValid,
            'dbConnected' => $dbConnected,
        ];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function install(
        string $adminName,
        string $adminUsername,
        string $adminEmail,
        string $adminPassword,
        string $adminPasswordConfirm,
        string $clientIp,
    ): array {
        if ($this->isInstalled()) {
            return [
                'success' => false,
                'errors' => ['A aplicação já está instalada.'],
            ];
        }

        $diagnostics = $this->runDiagnostics();
        if (!$diagnostics['canInstall']) {
            return [
                'success' => false,
                'errors' => ['Corrija todas as verificações pendentes do ambiente antes de concluir a instalação.'],
            ];
        }

        $errors = $this->validateAdminInput(
            $adminName,
            $adminUsername,
            $adminEmail,
            $adminPassword,
            $adminPasswordConfirm
        );

        if ($errors !== []) {
            return ['success' => false, 'errors' => $errors];
        }

        $installSqlPath = $this->config->basePath . DIRECTORY_SEPARATOR . 'database' . DIRECTORY_SEPARATOR . 'install.sql';
        $sqlContent = file_get_contents($installSqlPath);
        if ($sqlContent === false) {
            return [
                'success' => false,
                'errors' => ['Não foi possível ler o arquivo database/install.sql.'],
            ];
        }

        try {
            $pdo = $this->database->getConnection();
            $statements = $this->splitSqlStatements($sqlContent);

            foreach ($statements as $statement) {
                $pdo->exec($statement);
            }

            if ($this->userRepository->hasAnyUsers()) {
                return [
                    'success' => false,
                    'errors' => ['O banco principal já possui usuários cadastrados. Instalação bloqueada para proteger dados existentes.'],
                ];
            }

            $passwordHash = $this->passwordService->hash($adminPassword);
            $adminId = $this->userRepository->create(
                name: trim($adminName),
                username: trim($adminUsername),
                email: strtolower(trim($adminEmail)),
                passwordHash: $passwordHash,
                role: UserRole::Admin,
                isActive: true,
            );

            $this->auditLogRepository->record(
                userId: $adminId,
                action: 'system.installed',
                entityType: 'system',
                entityId: (string) $adminId,
                details: ['admin_username' => trim($adminUsername)],
                ipAddress: $clientIp,
            );

            $lockPayload = json_encode([
                'installed_at' => gmdate('c'),
                'php_version' => PHP_VERSION,
                'admin_id' => $adminId,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

            $written = file_put_contents(
                $this->config->installedLockPath(),
                ($lockPayload !== false ? $lockPayload : '{"installed":true}') . PHP_EOL,
                LOCK_EX
            );

            if ($written === false) {
                return [
                    'success' => false,
                    'errors' => ['Banco criado, mas não foi possível gravar storage/installed.lock. Verifique permissões de escrita.'],
                ];
            }

            $this->logger->info('Instalação inicial concluída com sucesso', [
                'admin_id' => $adminId,
                'ip' => $clientIp,
            ]);

            return ['success' => true, 'errors' => []];
        } catch (Throwable $e) {
            $this->logger->error('Erro durante o processo de instalação', [
                'exception' => $e::class,
                'message' => $e->getMessage(),
                'ip' => $clientIp,
            ]);

            return [
                'success' => false,
                'errors' => ['Falha ao aplicar o schema ou criar o administrador. Consulte os logs internos para detalhes.'],
            ];
        }
    }

    /**
     * Divide um script SQL em instruções individuais preservando strings e ignorando comentários.
     *
     * @return list<string>
     */
    public function splitSqlStatements(string $sql): array
    {
        $statements = [];
        $buffer = '';
        $length = strlen($sql);
        $inSingleQuote = false;
        $inDoubleQuote = false;
        $inBacktick = false;
        $inLineComment = false;
        $inBlockComment = false;

        for ($i = 0; $i < $length; $i++) {
            $char = $sql[$i];
            $next = ($i + 1 < $length) ? $sql[$i + 1] : '';

            if ($inLineComment) {
                if ($char === "\n") {
                    $inLineComment = false;
                    $buffer .= "\n";
                }
                continue;
            }

            if ($inBlockComment) {
                if ($char === '*' && $next === '/') {
                    $inBlockComment = false;
                    $i++;
                }
                continue;
            }

            if (!$inSingleQuote && !$inDoubleQuote && !$inBacktick) {
                if (($char === '-' && $next === '-') || $char === '#') {
                    $inLineComment = true;
                    continue;
                }

                if ($char === '/' && $next === '*') {
                    $inBlockComment = true;
                    $i++;
                    continue;
                }
            }

            if ($char === '\\' && ($inSingleQuote || $inDoubleQuote) && $next !== '') {
                $buffer .= $char . $next;
                $i++;
                continue;
            }

            if ($char === "'" && !$inDoubleQuote && !$inBacktick) {
                $inSingleQuote = !$inSingleQuote;
                $buffer .= $char;
                continue;
            }

            if ($char === '"' && !$inSingleQuote && !$inBacktick) {
                $inDoubleQuote = !$inDoubleQuote;
                $buffer .= $char;
                continue;
            }

            if ($char === '`' && !$inSingleQuote && !$inDoubleQuote) {
                $inBacktick = !$inBacktick;
                $buffer .= $char;
                continue;
            }

            if ($char === ';' && !$inSingleQuote && !$inDoubleQuote && !$inBacktick) {
                $trimmed = trim($buffer);
                if ($trimmed !== '') {
                    $statements[] = $trimmed;
                }
                $buffer = '';
                continue;
            }

            $buffer .= $char;
        }

        $remaining = trim($buffer);
        if ($remaining !== '') {
            $statements[] = $remaining;
        }

        return $statements;
    }

    /**
     * @return list<string>
     */
    private function validateAdminInput(
        string $name,
        string $username,
        string $email,
        string $password,
        string $passwordConfirm,
    ): array {
        $errors = [];

        $trimmedName = trim($name);
        if ($trimmedName === '' || mb_strlen($trimmedName, 'UTF-8') < 2 || mb_strlen($trimmedName, 'UTF-8') > 120) {
            $errors[] = 'Informe um nome válido (entre 2 e 120 caracteres).';
        }

        $trimmedUsername = trim($username);
        if (preg_match('/^[a-zA-Z0-9._-]{3,64}$/', $trimmedUsername) !== 1) {
            $errors[] = 'O login deve ter entre 3 e 64 caracteres (apenas letras, números, ponto, traço ou sublinhado).';
        }

        $trimmedEmail = trim($email);
        if (filter_var($trimmedEmail, FILTER_VALIDATE_EMAIL) === false || strlen($trimmedEmail) > 191) {
            $errors[] = 'Informe um endereço de e-mail válido.';
        }

        $passwordError = $this->passwordService->validatePolicy($password);
        if ($passwordError !== null) {
            $errors[] = $passwordError;
        }

        if ($password !== $passwordConfirm) {
            $errors[] = 'A confirmação de senha não confere.';
        }

        return $errors;
    }
}
