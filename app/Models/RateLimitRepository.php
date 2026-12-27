<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class RateLimitRepository implements RateLimitStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * Registra uma tentativa no bucket de forma atômica (sem race condition) e retorna o estado da janela.
     *
     * @return array{allowed: bool, hits: int, remaining: int, retryAfter: int}
     */
    public function consume(string $bucketKey, int $maxHits, int $windowSeconds): array
    {
        $pdo = $this->pdo();
        $now = time();
        $nowUtc = gmdate('Y-m-d H:i:s', $now);
        $nextResetUtc = gmdate('Y-m-d H:i:s', $now + $windowSeconds);
        $safeKey = substr($bucketKey, 0, 191);

        $pdo->beginTransaction();

        try {
            $upsert = $pdo->prepare(
                'INSERT INTO rate_limits (bucket_key, hits, window_reset_at)
                 VALUES (:bucket_key, 1, :next_reset)
                 ON DUPLICATE KEY UPDATE
                    hits = IF(window_reset_at <= :now_utc_hits, 1, hits + 1),
                    window_reset_at = IF(window_reset_at <= :now_utc_reset, :next_reset_update, window_reset_at)'
            );
            $upsert->execute([
                'bucket_key' => $safeKey,
                'next_reset' => $nextResetUtc,
                'now_utc_hits' => $nowUtc,
                'now_utc_reset' => $nowUtc,
                'next_reset_update' => $nextResetUtc,
            ]);

            $select = $pdo->prepare(
                'SELECT hits, window_reset_at
                 FROM rate_limits
                 WHERE bucket_key = :bucket_key
                 LIMIT 1'
            );
            $select->execute(['bucket_key' => $safeKey]);
            $row = $select->fetch();

            $pdo->commit();

            // Limpeza probabilística (~2%) de buckets expirados para evitar crescimento indefinido da tabela
            if (random_int(1, 50) === 1) {
                try {
                    $this->purgeExpired();
                } catch (\Throwable) {
                    // Falha de limpeza não deve interromper a requisição atual
                }
            }

            $currentHits = is_array($row) ? (int) $row['hits'] : 1;
            $resetTs = is_array($row)
                ? strtotime((string) $row['window_reset_at'] . ' UTC')
                : ($now + $windowSeconds);
            $retryAfter = $resetTs !== false ? max(1, $resetTs - $now) : $windowSeconds;

            return [
                'allowed' => $currentHits <= $maxHits,
                'hits' => $currentHits,
                'remaining' => max(0, $maxHits - $currentHits),
                'retryAfter' => $retryAfter,
            ];
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }
    }

    public function reset(string $bucketKey): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM rate_limits WHERE bucket_key = :bucket_key');
        $stmt->execute(['bucket_key' => substr($bucketKey, 0, 191)]);
    }

    public function purgeExpired(): int
    {
        $stmt = $this->pdo()->prepare('DELETE FROM rate_limits WHERE window_reset_at <= :now');
        $stmt->execute(['now' => gmdate('Y-m-d H:i:s')]);

        return $stmt->rowCount();
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
