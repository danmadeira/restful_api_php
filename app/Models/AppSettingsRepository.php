<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;
use Throwable;

final readonly class AppSettingsRepository implements AppSettingsStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @return array<string, string>
     */
    public function findAll(): array
    {
        $stmt = $this->pdo()->query('SELECT setting_key, setting_value FROM app_settings ORDER BY setting_key ASC');
        if ($stmt === false) {
            return [];
        }

        $settings = [];
        foreach ($stmt->fetchAll() as $row) {
            if (!is_array($row)) {
                continue;
            }
            $key = (string) ($row['setting_key'] ?? '');
            if ($key !== '') {
                $settings[$key] = (string) ($row['setting_value'] ?? '');
            }
        }

        return $settings;
    }

    /**
     * @param array<string, string> $settings
     */
    public function upsertMany(array $settings): void
    {
        if ($settings === []) {
            return;
        }

        $pdo = $this->pdo();
        $startedTransaction = !$pdo->inTransaction();
        if ($startedTransaction) {
            $pdo->beginTransaction();
        }

        try {
            $stmt = $pdo->prepare(
                'INSERT INTO app_settings (setting_key, setting_value)
                 VALUES (:setting_key, :setting_value)
                 ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)'
            );

            foreach ($settings as $key => $value) {
                $stmt->execute([
                    'setting_key' => substr($key, 0, 100),
                    'setting_value' => $value,
                ]);
            }

            if ($startedTransaction) {
                $pdo->commit();
            }
        } catch (Throwable $e) {
            if ($startedTransaction && $pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
