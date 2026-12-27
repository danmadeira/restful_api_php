<?php

declare(strict_types=1);

namespace App\Models;

final readonly class OAuthClient
{
    public function __construct(
        public int $id,
        public string $clientId,
        public string $clientSecretHash,
        public string $name,
        public string $scopes,
        public string $grantTypes,
        public ?string $redirectUri,
        public bool $isActive,
        public string $createdAt,
        public string $updatedAt,
        public int $activeTokenCount = 0,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $redirectUri = isset($row['redirect_uri']) && is_string($row['redirect_uri']) && $row['redirect_uri'] !== ''
            ? $row['redirect_uri']
            : null;

        return new self(
            id: (int) ($row['id'] ?? 0),
            clientId: (string) ($row['client_id'] ?? ''),
            clientSecretHash: (string) ($row['client_secret_hash'] ?? ''),
            name: (string) ($row['name'] ?? ''),
            scopes: (string) ($row['scopes'] ?? ''),
            grantTypes: (string) ($row['grant_types'] ?? 'client_credentials'),
            redirectUri: $redirectUri,
            isActive: ((int) ($row['is_active'] ?? 0)) === 1,
            createdAt: (string) ($row['created_at'] ?? ''),
            updatedAt: (string) ($row['updated_at'] ?? ''),
            activeTokenCount: (int) ($row['active_token_count'] ?? 0),
        );
    }

    /**
     * @return list<string>
     */
    public function scopeList(): array
    {
        return self::splitTokens($this->scopes);
    }

    /**
     * @return list<string>
     */
    public function grantTypeList(): array
    {
        return self::splitTokens($this->grantTypes);
    }

    /**
     * @return list<string>
     */
    public static function splitTokens(string $raw): array
    {
        $parts = preg_split('/[\s,]+/', trim($raw)) ?: [];
        $result = [];

        foreach ($parts as $part) {
            if ($part !== '') {
                $result[] = $part;
            }
        }

        return array_values(array_unique($result));
    }
}
