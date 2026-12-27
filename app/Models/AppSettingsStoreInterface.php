<?php

declare(strict_types=1);

namespace App\Models;

interface AppSettingsStoreInterface
{
    /**
     * @return array<string, string>
     */
    public function findAll(): array;

    /**
     * @param array<string, string> $settings
     */
    public function upsertMany(array $settings): void;
}
