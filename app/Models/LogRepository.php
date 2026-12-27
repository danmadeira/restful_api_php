<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class LogRepository implements LogStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @param array{
     *     path?: string,
     *     http_method?: string,
     *     status?: string,
     *     client_id?: string,
     *     date_from?: string,
     *     date_to?: string
     * } $filters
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
     *     total: int
     * }
     */
    public function searchApiRequestLogs(array $filters, int $limit, int $offset): array
    {
        $pdo = $this->pdo();
        $where = [];
        $params = [];

        $path = trim((string) ($filters['path'] ?? ''));
        if ($path !== '') {
            $where[] = 'l.path LIKE :path';
            $params[':path'] = '%' . $this->escapeLike($path) . '%';
        }

        $httpMethod = strtoupper(trim((string) ($filters['http_method'] ?? '')));
        if ($httpMethod !== '') {
            $where[] = 'l.http_method = :http_method';
            $params[':http_method'] = $httpMethod;
        }

        $status = strtolower(trim((string) ($filters['status'] ?? '')));
        if ($status === '2xx') {
            $where[] = 'l.http_status BETWEEN 200 AND 299';
        } elseif ($status === '3xx') {
            $where[] = 'l.http_status BETWEEN 300 AND 399';
        } elseif ($status === '4xx') {
            $where[] = 'l.http_status BETWEEN 400 AND 499';
        } elseif ($status === '5xx') {
            $where[] = 'l.http_status BETWEEN 500 AND 599';
        } elseif (preg_match('/^[1-5][0-9]{2}$/', $status) === 1) {
            $where[] = 'l.http_status = :http_status';
            $params[':http_status'] = (int) $status;
        }

        $clientId = trim((string) ($filters['client_id'] ?? ''));
        if ($clientId !== '') {
            $where[] = 'c.client_id LIKE :client_id';
            $params[':client_id'] = '%' . $this->escapeLike($clientId) . '%';
        }

        $dateFrom = trim((string) ($filters['date_from'] ?? ''));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom) === 1) {
            $where[] = 'l.created_at >= :date_from';
            $params[':date_from'] = $dateFrom . ' 00:00:00';
        }

        $dateTo = trim((string) ($filters['date_to'] ?? ''));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo) === 1) {
            $where[] = 'l.created_at <= :date_to';
            $params[':date_to'] = $dateTo . ' 23:59:59';
        }

        $whereSql = $where !== [] ? ' WHERE ' . implode(' AND ', $where) : '';

        $countSql = 'SELECT COUNT(*)
                     FROM api_request_logs l
                     LEFT JOIN oauth_clients c ON c.id = l.oauth_client_id'
            . $whereSql;

        $countStmt = $pdo->prepare($countSql);
        foreach ($params as $key => $value) {
            $countStmt->bindValue($key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $countStmt->execute();
        $total = (int) $countStmt->fetchColumn();

        $safeLimit = max(1, min(100, $limit));
        $safeOffset = max(0, $offset);

        $dataSql = 'SELECT l.id, l.endpoint_id, l.path, l.http_method, l.ip_address,
                           l.http_status, l.duration_ms, l.oauth_client_id, l.created_at,
                           c.client_id AS client_identifier
                    FROM api_request_logs l
                    LEFT JOIN oauth_clients c ON c.id = l.oauth_client_id'
            . $whereSql
            . ' ORDER BY l.id DESC LIMIT :limit OFFSET :offset';

        $dataStmt = $pdo->prepare($dataSql);
        foreach ($params as $key => $value) {
            $dataStmt->bindValue($key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $dataStmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $dataStmt->bindValue(':offset', $safeOffset, PDO::PARAM_INT);
        $dataStmt->execute();

        $items = [];
        foreach ($dataStmt->fetchAll() as $row) {
            if (!is_array($row)) {
                continue;
            }

            $items[] = [
                'id' => (int) ($row['id'] ?? 0),
                'endpoint_id' => isset($row['endpoint_id']) ? (int) $row['endpoint_id'] : null,
                'path' => (string) ($row['path'] ?? ''),
                'http_method' => (string) ($row['http_method'] ?? ''),
                'ip_address' => (string) ($row['ip_address'] ?? ''),
                'http_status' => (int) ($row['http_status'] ?? 0),
                'duration_ms' => (int) ($row['duration_ms'] ?? 0),
                'oauth_client_id' => isset($row['oauth_client_id']) ? (int) $row['oauth_client_id'] : null,
                'client_identifier' => isset($row['client_identifier']) ? (string) $row['client_identifier'] : null,
                'created_at' => (string) ($row['created_at'] ?? ''),
            ];
        }

        return ['items' => $items, 'total' => $total];
    }

    public function purgeApiRequestLogsBefore(string $cutoffUtc): int
    {
        $stmt = $this->pdo()->prepare('DELETE FROM api_request_logs WHERE created_at < :cutoff');
        $stmt->execute(['cutoff' => $cutoffUtc]);

        return $stmt->rowCount();
    }

    public function purgeAllApiRequestLogs(): int
    {
        $stmt = $this->pdo()->prepare('DELETE FROM api_request_logs');
        $stmt->execute();

        return $stmt->rowCount();
    }

    /**
     * @param array{
     *     action?: string,
     *     entity_type?: string,
     *     username?: string,
     *     date_from?: string,
     *     date_to?: string
     * } $filters
     * @return array{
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
     *     total: int
     * }
     */
    public function searchAuditLogs(array $filters, int $limit, int $offset): array
    {
        $pdo = $this->pdo();
        $where = [];
        $params = [];

        $action = trim((string) ($filters['action'] ?? ''));
        if ($action !== '') {
            $where[] = 'a.action LIKE :action';
            $params[':action'] = '%' . $this->escapeLike($action) . '%';
        }

        $entityType = trim((string) ($filters['entity_type'] ?? ''));
        if ($entityType !== '') {
            $where[] = 'a.entity_type LIKE :entity_type';
            $params[':entity_type'] = '%' . $this->escapeLike($entityType) . '%';
        }

        $username = trim((string) ($filters['username'] ?? ''));
        if ($username !== '') {
            $where[] = 'u.username LIKE :username';
            $params[':username'] = '%' . $this->escapeLike($username) . '%';
        }

        $dateFrom = trim((string) ($filters['date_from'] ?? ''));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateFrom) === 1) {
            $where[] = 'a.created_at >= :date_from';
            $params[':date_from'] = $dateFrom . ' 00:00:00';
        }

        $dateTo = trim((string) ($filters['date_to'] ?? ''));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dateTo) === 1) {
            $where[] = 'a.created_at <= :date_to';
            $params[':date_to'] = $dateTo . ' 23:59:59';
        }

        $whereSql = $where !== [] ? ' WHERE ' . implode(' AND ', $where) : '';

        $countSql = 'SELECT COUNT(*)
                     FROM audit_logs a
                     LEFT JOIN users u ON u.id = a.user_id'
            . $whereSql;

        $countStmt = $pdo->prepare($countSql);
        foreach ($params as $key => $value) {
            $countStmt->bindValue($key, $value, PDO::PARAM_STR);
        }
        $countStmt->execute();
        $total = (int) $countStmt->fetchColumn();

        $safeLimit = max(1, min(100, $limit));
        $safeOffset = max(0, $offset);

        $dataSql = 'SELECT a.id, a.user_id, a.action, a.entity_type, a.entity_id,
                           a.details_json, a.ip_address, a.created_at,
                           COALESCE(u.username, \'sistema\') AS actor_name
                    FROM audit_logs a
                    LEFT JOIN users u ON u.id = a.user_id'
            . $whereSql
            . ' ORDER BY a.id DESC LIMIT :limit OFFSET :offset';

        $dataStmt = $pdo->prepare($dataSql);
        foreach ($params as $key => $value) {
            $dataStmt->bindValue($key, $value, PDO::PARAM_STR);
        }
        $dataStmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $dataStmt->bindValue(':offset', $safeOffset, PDO::PARAM_INT);
        $dataStmt->execute();

        $items = [];
        foreach ($dataStmt->fetchAll() as $row) {
            if (!is_array($row)) {
                continue;
            }

            $items[] = [
                'id' => (int) ($row['id'] ?? 0),
                'user_id' => isset($row['user_id']) ? (int) $row['user_id'] : null,
                'actor_name' => (string) ($row['actor_name'] ?? 'sistema'),
                'action' => (string) ($row['action'] ?? ''),
                'entity_type' => (string) ($row['entity_type'] ?? ''),
                'entity_id' => isset($row['entity_id']) ? (string) $row['entity_id'] : null,
                'details_json' => isset($row['details_json']) ? (string) $row['details_json'] : null,
                'ip_address' => (string) ($row['ip_address'] ?? ''),
                'created_at' => (string) ($row['created_at'] ?? ''),
            ];
        }

        return ['items' => $items, 'total' => $total];
    }

    private function escapeLike(string $value): string
    {
        return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
