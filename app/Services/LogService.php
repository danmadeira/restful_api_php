<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Core\Security;
use App\Models\AuditRecorderInterface;
use App\Models\LogStoreInterface;
use App\Models\User;
use Throwable;

final readonly class LogService
{
    private const int MAX_ERROR_FILE_TAIL_BYTES = 262144; // 256 KB

    private string $logsDir;

    public function __construct(
        private LogStoreInterface $store,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
        private Security $security,
        string $logsDir,
    ) {
        $this->logsDir = rtrim($logsDir, '/\\');
    }

    /**
     * @param array<string, mixed> $rawFilters
     * @return array{
     *     items: list<array{
     *         id: int,
     *         endpoint_id: ?int,
     *         path: string,
     *         http_method: string,
     *         ip_address: string,
     *         http_status: int,
     *         duration_ms: int,
     *         oauth_client_id: ?int,
     *         client_identifier: ?string,
     *         created_at: string
     *     }>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{path: string, http_method: string, status: string, client_id: string, date_from: string, date_to: string}
     * }
     */
    public function listApiRequestLogs(array $rawFilters, int $page = 1, int $perPage = 30): array
    {
        $filters = [
            'path' => trim((string) ($rawFilters['path'] ?? '')),
            'http_method' => strtoupper(trim((string) ($rawFilters['http_method'] ?? ''))),
            'status' => strtolower(trim((string) ($rawFilters['status'] ?? ''))),
            'client_id' => trim((string) ($rawFilters['client_id'] ?? '')),
            'date_from' => $this->sanitizeDate((string) ($rawFilters['date_from'] ?? '')),
            'date_to' => $this->sanitizeDate((string) ($rawFilters['date_to'] ?? '')),
        ];

        $safePage = max(1, $page);
        $safePerPage = max(5, min(100, $perPage));
        $offset = ($safePage - 1) * $safePerPage;

        $result = $this->store->searchApiRequestLogs($filters, $safePerPage, $offset);
        $totalPages = max(1, (int) ceil($result['total'] / $safePerPage));
        if ($safePage > $totalPages && $result['total'] > 0) {
            $safePage = $totalPages;
            $result = $this->store->searchApiRequestLogs($filters, $safePerPage, ($safePage - 1) * $safePerPage);
        }

        return [
            'items' => $result['items'],
            'total' => $result['total'],
            'page' => min($safePage, $totalPages),
            'per_page' => $safePerPage,
            'total_pages' => $totalPages,
            'filters' => $filters,
        ];
    }

    /**
     * Expurga logs antigos (ou todos) da tabela api_request_logs — exclusivo admin.
     *
     * @return array{success: bool, deleted: int, error: ?string}
     */
    public function purgeApiRequestLogs(User $actor, string $mode, int $retentionDays, string $clientIp): array
    {
        if (!$actor->role->canManageSettings()) {
            return ['success' => false, 'deleted' => 0, 'error' => 'Apenas administradores podem expurgar logs de requisições.'];
        }

        $safeRetention = max(1, min(3650, $retentionDays));

        if ($mode === 'all') {
            $deleted = $this->store->purgeAllApiRequestLogs();
            $auditDetails = ['mode' => 'all', 'deleted_rows' => $deleted];
        } elseif ($mode === 'retention') {
            $cutoffUtc = gmdate('Y-m-d H:i:s', time() - ($safeRetention * 86400));
            $deleted = $this->store->purgeApiRequestLogsBefore($cutoffUtc);
            $auditDetails = ['mode' => 'retention', 'retention_days' => $safeRetention, 'cutoff_utc' => $cutoffUtc, 'deleted_rows' => $deleted];
        } else {
            return ['success' => false, 'deleted' => 0, 'error' => 'Modo de expurgo inválido.'];
        }

        try {
            $this->auditLog->record(
                userId: $actor->id,
                action: 'logs.api_requests_purged',
                entityType: 'api_request_logs',
                entityId: null,
                details: $auditDetails,
                ipAddress: $clientIp,
            );
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao auditar expurgo de logs da API', ['error' => $e->getMessage()]);
        }

        return ['success' => true, 'deleted' => $deleted, 'error' => null];
    }

    /**
     * @param array<string, mixed> $rawFilters
     * @return array{
     *     allowed: bool,
     *     items: list<array{
     *         id: int,
     *         user_id: ?int,
     *         actor_name: string,
     *         action: string,
     *         entity_type: string,
     *         entity_id: ?string,
     *         details_json: ?string,
     *         ip_address: string,
     *         created_at: string
     *     }>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{action: string, entity_type: string, username: string, date_from: string, date_to: string}
     * }
     */
    public function listAuditLogs(User $actor, array $rawFilters, int $page = 1, int $perPage = 30): array
    {
        $filters = [
            'action' => trim((string) ($rawFilters['action'] ?? '')),
            'entity_type' => trim((string) ($rawFilters['entity_type'] ?? '')),
            'username' => trim((string) ($rawFilters['username'] ?? '')),
            'date_from' => $this->sanitizeDate((string) ($rawFilters['date_from'] ?? '')),
            'date_to' => $this->sanitizeDate((string) ($rawFilters['date_to'] ?? '')),
        ];

        if (!$actor->role->canViewAuditLogs()) {
            return [
                'allowed' => false,
                'items' => [],
                'total' => 0,
                'page' => 1,
                'per_page' => $perPage,
                'total_pages' => 1,
                'filters' => $filters,
            ];
        }

        $safePage = max(1, $page);
        $safePerPage = max(5, min(100, $perPage));
        $offset = ($safePage - 1) * $safePerPage;

        $result = $this->store->searchAuditLogs($filters, $safePerPage, $offset);
        $totalPages = max(1, (int) ceil($result['total'] / $safePerPage));
        if ($safePage > $totalPages && $result['total'] > 0) {
            $safePage = $totalPages;
            $result = $this->store->searchAuditLogs($filters, $safePerPage, ($safePage - 1) * $safePerPage);
        }

        return [
            'allowed' => true,
            'items' => $result['items'],
            'total' => $result['total'],
            'page' => min($safePage, $totalPages),
            'per_page' => $safePerPage,
            'total_pages' => $totalPages,
            'filters' => $filters,
        ];
    }

    /**
     * Lista arquivos .log disponíveis em storage/logs/ (exclusivo admin).
     *
     * @return list<array{name: string, size_bytes: int, modified_at: string}>
     */
    public function listErrorLogFiles(User $actor): array
    {
        if (!$actor->role->canViewErrorLogs() || !is_dir($this->logsDir)) {
            return [];
        }

        $entries = @scandir($this->logsDir);
        if (!is_array($entries)) {
            return [];
        }

        $files = [];
        foreach ($entries as $entry) {
            if (preg_match('/^[a-zA-Z0-9_-]{1,80}\.log$/', $entry) !== 1) {
                continue;
            }

            $fullPath = $this->logsDir . DIRECTORY_SEPARATOR . $entry;
            if (!is_file($fullPath) || !$this->security->isPathWithinDirectory($fullPath, $this->logsDir)) {
                continue;
            }

            $size = @filesize($fullPath);
            $mtime = @filemtime($fullPath);

            $files[] = [
                'name' => $entry,
                'size_bytes' => is_int($size) ? $size : 0,
                'modified_at' => is_int($mtime) ? gmdate('Y-m-d H:i:s', $mtime) : '',
            ];
        }

        usort($files, static fn (array $a, array $b): int => strcmp($b['name'], $a['name']));

        return $files;
    }

    /**
     * Lê as últimas entradas JSONL de um arquivo de log específico (anti-path-traversal).
     *
     * @return array{
     *     allowed: bool,
     *     valid: bool,
     *     entries: list<array{timestamp: string, level: string, message: string, context_json: ?string}>,
     *     error: ?string
     * }
     */
    public function readErrorLogFile(User $actor, string $filename, int $maxEntries = 150): array
    {
        if (!$actor->role->canViewErrorLogs()) {
            return ['allowed' => false, 'valid' => false, 'entries' => [], 'error' => 'Acesso negado aos logs de erro.'];
        }

        if (str_contains($filename, "\0") || preg_match('/^[a-zA-Z0-9_-]{1,80}\.log$/', $filename) !== 1) {
            return ['allowed' => true, 'valid' => false, 'entries' => [], 'error' => 'Nome de arquivo de log inválido.'];
        }

        $fullPath = $this->logsDir . DIRECTORY_SEPARATOR . $filename;
        if (!is_file($fullPath) || !$this->security->isPathWithinDirectory($fullPath, $this->logsDir)) {
            return ['allowed' => true, 'valid' => false, 'entries' => [], 'error' => 'Arquivo de log não encontrado.'];
        }

        $handle = @fopen($fullPath, 'rb');
        if ($handle === false) {
            return ['allowed' => true, 'valid' => false, 'entries' => [], 'error' => 'Não foi possível ler o arquivo de log.'];
        }

        $fileSize = (int) (@filesize($fullPath) ?: 0);
        if ($fileSize > self::MAX_ERROR_FILE_TAIL_BYTES) {
            fseek($handle, $fileSize - self::MAX_ERROR_FILE_TAIL_BYTES);
            // Descarta possível linha parcial inicial
            fgets($handle);
        }

        $content = stream_get_contents($handle);
        fclose($handle);

        if (!is_string($content) || trim($content) === '') {
            return ['allowed' => true, 'valid' => true, 'entries' => [], 'error' => null];
        }

        $lines = preg_split('/\r\n|\r|\n/', trim($content)) ?: [];
        $safeMax = max(10, min(500, $maxEntries));
        if (count($lines) > $safeMax) {
            $lines = array_slice($lines, -$safeMax);
        }

        $entries = [];
        foreach (array_reverse($lines) as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }

            $decoded = json_decode($trimmed, true);
            if (is_array($decoded)) {
                $contextJson = null;
                if (isset($decoded['context']) && is_array($decoded['context']) && $decoded['context'] !== []) {
                    $encodedCtx = json_encode($decoded['context'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                    if ($encodedCtx !== false) {
                        $contextJson = $encodedCtx;
                    }
                }

                $entries[] = [
                    'timestamp' => (string) ($decoded['timestamp'] ?? ''),
                    'level' => strtoupper((string) ($decoded['level'] ?? 'INFO')),
                    'message' => (string) ($decoded['message'] ?? ''),
                    'context_json' => $contextJson,
                ];
            } else {
                $entries[] = [
                    'timestamp' => '',
                    'level' => 'RAW',
                    'message' => $trimmed,
                    'context_json' => null,
                ];
            }
        }

        return ['allowed' => true, 'valid' => true, 'entries' => $entries, 'error' => null];
    }

    private function sanitizeDate(string $value): string
    {
        $trimmed = trim($value);

        return preg_match('/^\d{4}-\d{2}-\d{2}$/', $trimmed) === 1 ? $trimmed : '';
    }
}
