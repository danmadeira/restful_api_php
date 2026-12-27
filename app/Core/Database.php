<?php

declare(strict_types=1);

namespace App\Core;

use App\Config\AppConfig;
use App\Services\DatabaseConnectorInterface;
use InvalidArgumentException;
use PDO;

final class Database implements DatabaseConnectorInterface
{
    private ?PDO $connection = null;

    public function __construct(
        private readonly AppConfig $config,
    ) {
    }

    public function getConnection(): PDO
    {
        if ($this->connection instanceof PDO) {
            return $this->connection;
        }

        if ($this->config->dbName === '' || $this->config->dbUser === '') {
            throw new InvalidArgumentException('Configurações de banco de dados principal incompletas.');
        }

        $this->connection = $this->createConnection(
            host: $this->config->dbHost,
            port: $this->config->dbPort,
            databaseName: $this->config->dbName,
            username: $this->config->dbUser,
            password: $this->config->dbPass,
            charset: $this->config->dbCharset,
            forceUtc: true,
        );

        return $this->connection;
    }

    public function createConnection(
        string $host,
        int $port,
        string $databaseName,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
        bool $forceUtc = false,
    ): PDO {
        $safeCharset = $this->sanitizeCharset($charset);

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $host,
            $port,
            $databaseName,
            $safeCharset
        );

        $pdo = new PDO($dsn, $username, $password, $this->defaultOptions($timeoutSeconds));
        if ($forceUtc) {
            $pdo->exec("SET time_zone = '+00:00'");
        }

        return $pdo;
    }

    public function createServerConnection(
        string $host,
        int $port,
        string $username,
        string $password,
        string $charset = 'utf8mb4',
        int $timeoutSeconds = 5,
    ): PDO {
        $safeCharset = $this->sanitizeCharset($charset);

        $dsn = sprintf(
            'mysql:host=%s;port=%d;charset=%s',
            $host,
            $port,
            $safeCharset
        );

        return new PDO($dsn, $username, $password, $this->defaultOptions($timeoutSeconds));
    }

    public function disconnect(): void
    {
        $this->connection = null;
    }

    private function sanitizeCharset(string $charset): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,32}$/', $charset) !== 1) {
            throw new InvalidArgumentException('Charset de banco de dados inválido.');
        }

        return $charset;
    }

    /**
     * @return array<int, mixed>
     */
    private function defaultOptions(int $timeoutSeconds): array
    {
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_STRINGIFY_FETCHES => false,
            PDO::ATTR_TIMEOUT => max(1, $timeoutSeconds),
        ];

        if (defined('PDO::MYSQL_ATTR_MULTI_STATEMENTS')) {
            $options[PDO::MYSQL_ATTR_MULTI_STATEMENTS] = false;
        }

        return $options;
    }
}
