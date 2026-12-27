<?php

declare(strict_types=1);

namespace App\Models;

interface LogStoreInterface
{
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
    public function searchApiRequestLogs(array $filters, int $limit, int $offset): array;

    public function purgeApiRequestLogsBefore(string $cutoffUtc): int;

    public function purgeAllApiRequestLogs(): int;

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
    public function searchAuditLogs(array $filters, int $limit, int $offset): array;
}
