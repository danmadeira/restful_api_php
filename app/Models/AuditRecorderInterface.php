<?php

declare(strict_types=1);

namespace App\Models;

interface AuditRecorderInterface
{
    /**
     * @param array<string, mixed> $details
     */
    public function record(
        ?int $userId,
        string $action,
        string $entityType,
        ?string $entityId,
        array $details,
        string $ipAddress,
    ): void;
}
