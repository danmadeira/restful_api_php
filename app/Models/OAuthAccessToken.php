<?php

declare(strict_types=1);

namespace App\Models;

final readonly class OAuthAccessToken
{
    public function __construct(
        public int $id,
        public string $tokenHash,
        public int $oauthClientId,
        public string $clientIdentifier,
        public string $clientName,
        public bool $clientIsActive,
        public string $scopes,
        public string $expiresAt,
        public ?string $revokedAt,
        public string $createdAt,
        public string $clientScopes = '',
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $revokedAt = isset($row['revoked_at']) && is_string($row['revoked_at']) && $row['revoked_at'] !== ''
            ? $row['revoked_at']
            : null;

        return new self(
            id: (int) ($row['id'] ?? 0),
            tokenHash: (string) ($row['token_hash'] ?? ''),
            oauthClientId: (int) ($row['oauth_client_id'] ?? 0),
            clientIdentifier: (string) ($row['client_id'] ?? ''),
            clientName: (string) ($row['client_name'] ?? ''),
            clientIsActive: ((int) ($row['client_is_active'] ?? 0)) === 1,
            scopes: (string) ($row['scopes'] ?? ''),
            expiresAt: (string) ($row['expires_at'] ?? ''),
            revokedAt: $revokedAt,
            createdAt: (string) ($row['created_at'] ?? ''),
            clientScopes: (string) ($row['client_scopes'] ?? ($row['scopes'] ?? '')),
        );
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt !== null;
    }

    public function isExpired(?int $nowTimestamp = null): bool
    {
        $now = $nowTimestamp ?? time();
        $exp = strtotime($this->expiresAt . ' UTC');

        return $exp === false || $exp <= $now;
    }

    public function isValid(?int $nowTimestamp = null): bool
    {
        return $this->clientIsActive && !$this->isRevoked() && !$this->isExpired($nowTimestamp);
    }

    /**
     * @return list<string>
     */
    public function scopeList(): array
    {
        return OAuthClient::splitTokens($this->scopes);
    }

    /**
     * Interseção entre os escopos do token e os escopos atualmente autorizados no cliente.
     *
     * @return list<string>
     */
    public function effectiveScopeList(): array
    {
        $tokenScopes = $this->scopeList();
        $allowedClientScopes = OAuthClient::splitTokens($this->clientScopes);

        return array_values(array_intersect($tokenScopes, $allowedClientScopes));
    }
}
