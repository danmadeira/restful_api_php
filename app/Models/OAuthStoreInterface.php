<?php

declare(strict_types=1);

namespace App\Models;

interface OAuthStoreInterface
{
    /**
     * @return list<OAuthClient>
     */
    public function findAllClientsWithTokenCount(): array;

    public function findClientById(int $id): ?OAuthClient;

    public function findClientByClientId(string $clientId): ?OAuthClient;

    public function createClient(
        string $clientId,
        string $clientSecretHash,
        string $name,
        string $scopes,
        string $grantTypes,
        ?string $redirectUri,
        bool $isActive,
    ): int;

    public function updateClient(
        int $id,
        string $name,
        string $scopes,
        string $grantTypes,
        ?string $redirectUri,
        bool $isActive,
    ): void;

    public function updateClientSecretHash(int $id, string $newSecretHash): void;

    public function setClientActive(int $id, bool $isActive): void;

    public function deleteClient(int $id): void;

    public function createAccessToken(
        string $tokenHash,
        int $oauthClientId,
        string $scopes,
        string $expiresAtUtc,
    ): int;

    public function findAccessTokenByHash(string $tokenHash): ?OAuthAccessToken;

    /**
     * @return list<OAuthAccessToken>
     */
    public function findRecentTokens(int $limit = 50): array;

    public function revokeTokenById(int $tokenId): bool;

    public function revokeAllTokensForClient(int $oauthClientId): int;

    public function purgeExpiredAndRevokedTokens(): int;
}
