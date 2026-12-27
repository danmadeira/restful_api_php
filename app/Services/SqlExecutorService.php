<?php

declare(strict_types=1);

namespace App\Services;

use App\Config\AppConfig;
use App\Core\Logger;
use App\Models\ApiDatabase;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use PDO;
use Throwable;

final readonly class SqlExecutorService
{
    public const int DEFAULT_MAX_RESULT_ROWS = 200;
    private const int MAX_SQL_LENGTH = 65536;

    public function __construct(
        private DatabaseConnectionService $databaseService,
        private AppConfig $config,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
        private int $maxResultRows = self::DEFAULT_MAX_RESULT_ROWS,
    ) {
    }

    /**
     * Executa uma única instrução SQL sobre um banco cadastrado em api_databases (exclusivo admin).
     *
     * @return array{
     *     success: bool,
     *     error: ?string,
     *     columns: list<string>,
     *     rows: list<list<mixed>>,
     *     truncated: bool,
     *     max_rows: int,
     *     row_count: int,
     *     affected_rows: int,
     *     duration_ms: int,
     *     command_type: string
     * }
     */
    public function execute(
        User $actor,
        int $databaseId,
        string $sql,
        bool $confirmed,
        string $clientIp,
    ): array {
        $empty = [
            'success' => false,
            'error' => null,
            'columns' => [],
            'rows' => [],
            'truncated' => false,
            'max_rows' => $this->maxResultRows,
            'row_count' => 0,
            'affected_rows' => 0,
            'duration_ms' => 0,
            'command_type' => '',
        ];

        if (!$actor->role->canUseSqlExecutor()) {
            $empty['error'] = 'Acesso negado: o Mini Executor SQL é restrito a administradores.';

            return $empty;
        }

        if (!$confirmed) {
            $empty['error'] = 'Confirme explicitamente que deseja executar a instrução SQL neste banco de dados.';

            return $empty;
        }

        $db = $this->databaseService->findById($databaseId);
        if ($db === null) {
            $empty['error'] = 'Conexão de banco de dados não encontrada.';

            return $empty;
        }

        if (!$db->isActive) {
            $empty['error'] = 'A conexão selecionada está desativada. Ative-a antes de executar instruções SQL.';

            return $empty;
        }

        if ($this->isMainBuilderDatabase($db)) {
            $empty['error'] = 'Execução bloqueada: o Mini Executor SQL não pode operar sobre o banco principal do Builder.';

            return $empty;
        }

        $validationError = $this->validateSql($sql);
        if ($validationError !== null) {
            $empty['error'] = $validationError;

            return $empty;
        }

        $trimmedSql = rtrim(trim($sql), "; \t\n\r\0\x0B");
        $commandType = $this->detectCommandType($trimmedSql);
        $sqlPreview = $this->buildSqlPreview($trimmedSql);

        $startNs = hrtime(true);

        try {
            $pdo = $this->databaseService->openActiveConnection($db->id);
            $stmt = $pdo->query($trimmedSql);

            $columns = [];
            $rows = [];
            $truncated = false;
            $affectedRows = 0;

            if ($stmt !== false && $stmt->columnCount() > 0) {
                $colCount = $stmt->columnCount();
                for ($i = 0; $i < $colCount; $i++) {
                    $meta = $stmt->getColumnMeta($i);
                    $columns[] = is_array($meta) && isset($meta['name'])
                        ? (string) $meta['name']
                        : 'col_' . $i;
                }

                $fetched = 0;
                while (($row = $stmt->fetch(PDO::FETCH_NUM)) !== false) {
                    if ($fetched >= $this->maxResultRows) {
                        $truncated = true;
                        break;
                    }
                    $rows[] = array_values($row);
                    $fetched++;
                }
            } elseif ($stmt !== false) {
                $affectedRows = $stmt->rowCount();
            }

            $durationMs = (int) round((hrtime(true) - $startNs) / 1_000_000);

            $this->safeAudit(
                userId: $actor->id,
                action: 'database.sql_executed',
                entityId: (string) $db->id,
                details: [
                    'database_name' => $db->databaseName,
                    'connection_name' => $db->name,
                    'command_type' => $commandType,
                    'row_count' => count($rows),
                    'affected_rows' => $affectedRows,
                    'truncated' => $truncated,
                    'duration_ms' => $durationMs,
                    'sql_preview' => $sqlPreview,
                ],
                ipAddress: $clientIp,
            );

            return [
                'success' => true,
                'error' => null,
                'columns' => $columns,
                'rows' => $rows,
                'truncated' => $truncated,
                'max_rows' => $this->maxResultRows,
                'row_count' => count($rows),
                'affected_rows' => $affectedRows,
                'duration_ms' => $durationMs,
                'command_type' => $commandType,
            ];
        } catch (Throwable $e) {
            $durationMs = (int) round((hrtime(true) - $startNs) / 1_000_000);

            $this->logger->warning('Falha ao executar SQL no Mini Executor', [
                'database_id' => $db->id,
                'database_name' => $db->databaseName,
                'command_type' => $commandType,
                'error' => $e->getMessage(),
            ]);

            $this->safeAudit(
                userId: $actor->id,
                action: 'database.sql_failed',
                entityId: (string) $db->id,
                details: [
                    'database_name' => $db->databaseName,
                    'connection_name' => $db->name,
                    'command_type' => $commandType,
                    'duration_ms' => $durationMs,
                    'sql_preview' => $sqlPreview,
                ],
                ipAddress: $clientIp,
            );

            $empty['duration_ms'] = $durationMs;
            $empty['command_type'] = $commandType;
            $empty['error'] = 'Erro ao executar SQL: ' . $e->getMessage();

            return $empty;
        }
    }

    public function validateSql(string $sql): ?string
    {
        if (str_contains($sql, "\0")) {
            return 'A instrução SQL contém bytes nulos inválidos.';
        }

        $trimmed = trim($sql);
        if ($trimmed === '') {
            return 'Informe uma instrução SQL para executar.';
        }

        if (strlen($trimmed) > self::MAX_SQL_LENGTH) {
            return 'A instrução SQL excede o tamanho máximo permitido (64 KB).';
        }

        if ($this->hasMultipleStatements($trimmed)) {
            return 'Por segurança, execute apenas uma instrução SQL por vez (múltiplos comandos separados por ";" não são permitidos).';
        }

        if (preg_match('/\/\*M?!/i', $trimmed) === 1) {
            return 'Comentários condicionais executáveis (/*! ... */) são bloqueados no Mini Executor SQL.';
        }

        $normalized = $this->stripComments($trimmed);
        if ($normalized === '') {
            return 'A instrução SQL não contém comandos executáveis.';
        }

        if (preg_match('/^\s*USE\b/i', $normalized) === 1) {
            return 'O comando USE é bloqueado no Mini Executor SQL para manter o isolamento no banco selecionado.';
        }

        if (preg_match('/\b(INTO\s+(OUTFILE|DUMPFILE)|LOAD\s+DATA|LOAD_FILE\s*\()/i', $normalized) === 1) {
            return 'Operações de leitura/escrita em arquivos do servidor (OUTFILE, DUMPFILE, LOAD DATA, LOAD_FILE) são bloqueadas.';
        }

        if (preg_match('/^\s*(PREPARE|EXECUTE|DEALLOCATE)\b/i', $normalized) === 1) {
            return 'Comandos SQL dinâmicos (PREPARE/EXECUTE) são bloqueados no Mini Executor SQL.';
        }

        if ($this->referencesMainBuilderDatabase($normalized)) {
            return 'Referências ao banco principal do PHP RESTful API Builder são bloqueadas no Mini Executor SQL.';
        }

        return null;
    }

    private function isMainBuilderDatabase(ApiDatabase $db): bool
    {
        if ($this->config->dbName === '' || $db->databaseName === '') {
            return false;
        }

        if (strtolower($db->databaseName) !== strtolower($this->config->dbName)) {
            return false;
        }

        if ($db->port !== $this->config->dbPort) {
            return false;
        }

        return $this->normalizeHost($db->host) === $this->normalizeHost($this->config->dbHost);
    }

    private function referencesMainBuilderDatabase(string $sql): bool
    {
        $mainDb = trim($this->config->dbName);
        if ($mainDb === '') {
            return false;
        }

        $quoted = preg_quote($mainDb, '/');
        $pattern = '/(?:`|\\b)' . $quoted . '`?\s*\./i';

        return preg_match($pattern, $sql) === 1;
    }

    private function hasMultipleStatements(string $sql): bool
    {
        $len = strlen($sql);
        $inSingle = false;
        $inDouble = false;
        $inBacktick = false;
        $inLineComment = false;
        $inBlockComment = false;
        $foundSemicolon = false;

        for ($i = 0; $i < $len; $i++) {
            $ch = $sql[$i];
            $next = $i + 1 < $len ? $sql[$i + 1] : '';

            if ($inLineComment) {
                if ($ch === "\n") {
                    $inLineComment = false;
                }
                continue;
            }

            if ($inBlockComment) {
                if ($ch === '*' && $next === '/') {
                    $inBlockComment = false;
                    $i++;
                }
                continue;
            }

            if ($inSingle) {
                if ($ch === '\\') {
                    $i++;
                } elseif ($ch === "'") {
                    $inSingle = false;
                }
                continue;
            }

            if ($inDouble) {
                if ($ch === '\\') {
                    $i++;
                } elseif ($ch === '"') {
                    $inDouble = false;
                }
                continue;
            }

            if ($inBacktick) {
                if ($ch === '`') {
                    $inBacktick = false;
                }
                continue;
            }

            if ($ch === '-' && $next === '-') {
                $inLineComment = true;
                $i++;
                continue;
            }

            if ($ch === '#') {
                $inLineComment = true;
                continue;
            }

            if ($ch === '/' && $next === '*') {
                $inBlockComment = true;
                $i++;
                continue;
            }

            if ($ch === "'") {
                $inSingle = true;
                continue;
            }

            if ($ch === '"') {
                $inDouble = true;
                continue;
            }

            if ($ch === '`') {
                $inBacktick = true;
                continue;
            }

            if ($ch === ';') {
                $foundSemicolon = true;
                continue;
            }

            if ($foundSemicolon && !ctype_space($ch)) {
                return true;
            }
        }

        return false;
    }

    private function stripComments(string $sql): string
    {
        $noBlock = preg_replace('/\/\*.*?\*\//s', ' ', $sql) ?? $sql;
        $noLine = preg_replace('/(--[^\r\n]*|#[^\r\n]*)/', ' ', $noBlock) ?? $noBlock;

        return trim($noLine);
    }

    private function detectCommandType(string $sql): string
    {
        $clean = $this->stripComments($sql);
        if (preg_match('/^\s*([a-zA-Z]+)/', $clean, $matches) === 1) {
            return strtoupper($matches[1]);
        }

        return 'UNKNOWN';
    }

    private function buildSqlPreview(string $sql): string
    {
        $compact = preg_replace('/\s+/', ' ', trim($sql)) ?? trim($sql);

        return mb_strlen($compact, 'UTF-8') > 300
            ? mb_substr($compact, 0, 297, 'UTF-8') . '...'
            : $compact;
    }

    private function normalizeHost(string $host): string
    {
        $normalized = strtolower(trim($host));
        if (in_array($normalized, ['localhost', '127.0.0.1', '::1'], true)) {
            return 'local';
        }

        return $normalized;
    }

    /**
     * @param array<string, mixed> $details
     */
    private function safeAudit(
        int $userId,
        string $action,
        string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        try {
            $this->auditLog->record($userId, $action, 'api_database', $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria do Mini Executor SQL', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
