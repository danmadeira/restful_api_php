<?php

declare(strict_types=1);

namespace App\Models;

interface RateLimitStoreInterface
{
    /**
     * @return array{allowed: bool, hits: int, remaining: int, retryAfter: int}
     */
    public function consume(string $bucketKey, int $maxHits, int $windowSeconds): array;

    public function reset(string $bucketKey): void;
}
