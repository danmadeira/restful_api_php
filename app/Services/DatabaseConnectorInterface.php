<?php

declare(strict_types=1);

namespace App\Services;

use PDO;

interface DatabaseConnectorInterface
{
    public function createConnection(
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
        bool $forceUtc = false,
    ): PDO;

    public function createServerConnection(
        string $host,
        int $port,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
    ): PDO;
}
