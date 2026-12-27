<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class DashboardRepository
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @return array{
     *     active_endpoints: int,
     *     active_methods: int,
     *     active_oauth_clients: int,
     *     active_databases: int,
     *     active_users: int,
     *     requests_24h_total: int,
     *     requests_24h_success: int,
     *     requests_24h_error: int
     * }
     */
    public function getSummaryMetrics(): array
    {
        $pdo = $this->pdo();

        $activeEndpoints = $this->scalarCount($pdo, 'SELECT COUNT(*) FROM api_endpoints WHERE is_active = 1');
        $activeMethods = $this->scalarCount(
            $pdo,
            'SELECT COUNT(*)
             FROM api_endpoint_methods m
             INNER JOIN api_endpoints e ON e.id = m.endpoint_id
             WHERE m.is_active = 1 AND e.is_active = 1'
        );
        $activeOAuthClients = $this->scalarCount($pdo, 'SELECT COUNT(*) FROM oauth_clients WHERE is_active = 1');
        $activeDatabases = $this->scalarCount($pdo, 'SELECT COUNT(*) FROM api_databases WHERE is_active = 1');
        $activeUsers = $this->scalarCount($pdo, 'SELECT COUNT(*) FROM users WHERE is_active = 1');

        $since24h = gmdate('Y-m-d H:i:s', time() - 86400);
        $reqStmt = $pdo->prepare(
            'SELECT
                COUNT(*) AS total_count,
                COALESCE(SUM(CASE WHEN http_status < 400 THEN 1 ELSE 0 END), 0) AS success_count,
                COALESCE(SUM(CASE WHEN http_status >= 400 THEN 1 ELSE 0 END), 0) AS error_count
             FROM api_request_logs
             WHERE created_at >= :since'
        );
        $reqStmt->execute(['since' => $since24h]);
        $reqRow = $reqStmt->fetch();

        return [
            'active_endpoints' => $activeEndpoints,
            'active_methods' => $activeMethods,
            'active_oauth_clients' => $activeOAuthClients,
            'active_databases' => $activeDatabases,
            'active_users' => $activeUsers,
            'requests_24h_total' => is_array($reqRow) ? (int) ($reqRow['total_count'] ?? 0) : 0,
            'requests_24h_success' => is_array($reqRow) ? (int) ($reqRow['success_count'] ?? 0) : 0,
            'requests_24h_error' => is_array($reqRow) ? (int) ($reqRow['error_count'] ?? 0) : 0,
        ];
    }

    /**
     * @return list<array{
     *     id: int,
     *     action: string,
     *     entity_type: string,
     *     entity_id: ?string,
     *     ip_address: string,
     *     created_at: string,
     *     actor_name: string
     * }>
     */
    public function getRecentAuditEvents(int $limit = 10): array
    {
        $safeLimit = max(1, min(50, $limit));
        $stmt = $this->pdo()->prepare(
            'SELECT a.id, a.action, a.entity_type, a.entity_id, a.ip_address, a.created_at,
                    COALESCE(u.username, \'sistema\') AS actor_name
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.user_id
             ORDER BY a.id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $stmt->execute();

        $events = [];
        foreach ($stmt->fetchAll() as $row) {
            if (!is_array($row)) {
                continue;
            }

            $events[] = [
                'id' => (int) ($row['id'] ?? 0),
                'action' => (string) ($row['action'] ?? ''),
                'entity_type' => (string) ($row['entity_type'] ?? ''),
                'entity_id' => isset($row['entity_id']) ? (string) $row['entity_id'] : null,
                'ip_address' => (string) ($row['ip_address'] ?? ''),
                'created_at' => (string) ($row['created_at'] ?? ''),
                'actor_name' => (string) ($row['actor_name'] ?? 'sistema'),
            ];
        }

        return $events;
    }

    private function scalarCount(PDO $pdo, string $sql): int
    {
        $stmt = $pdo->query($sql);

        return $stmt !== false ? (int) $stmt->fetchColumn() : 0;
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
