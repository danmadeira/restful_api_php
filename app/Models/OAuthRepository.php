<?php

declare(strict_types=1);

namespace App\Models;

use App\Core\Database;
use PDO;

final readonly class OAuthRepository implements OAuthStoreInterface
{
    public function __construct(
        private Database $database,
    ) {
    }

    /**
     * @return list<OAuthClient>
     */
    public function findAllClientsWithTokenCount(): array
    {
        $nowUtc = gmdate('Y-m-d H:i:s');
        $stmt = $this->pdo()->prepare(
            'SELECT c.id, c.client_id, c.client_secret_hash, c.name, c.scopes, c.grant_types,
                    c.redirect_uri, c.is_active, c.created_at, c.updated_at,
                    (
                        SELECT COUNT(*)
                        FROM oauth_access_tokens t
                        WHERE t.oauth_client_id = c.id
                          AND t.revoked_at IS NULL
                          AND t.expires_at > :now_utc
                    ) AS active_token_count
             FROM oauth_clients c
             ORDER BY c.id ASC'
        );
        $stmt->execute(['now_utc' => $nowUtc]);

        $clients = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $clients[] = OAuthClient::fromRow($row);
            }
        }

        return $clients;
    }

    public function findClientById(int $id): ?OAuthClient
    {
        $stmt = $this->pdo()->prepare(
            'SELECT id, client_id, client_secret_hash, name, scopes, grant_types,
                    redirect_uri, is_active, created_at, updated_at
             FROM oauth_clients
             WHERE id = :id
             LIMIT 1'
        );
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();

        return is_array($row) ? OAuthClient::fromRow($row) : null;
    }

    public function findClientByClientId(string $clientId): ?OAuthClient
    {
        $stmt = $this->pdo()->prepare(
            'SELECT id, client_id, client_secret_hash, name, scopes, grant_types,
                    redirect_uri, is_active, created_at, updated_at
             FROM oauth_clients
             WHERE client_id = :client_id
             LIMIT 1'
        );
        $stmt->execute(['client_id' => trim($clientId)]);
        $row = $stmt->fetch();

        return is_array($row) ? OAuthClient::fromRow($row) : null;
    }

    public function createClient(
        string $clientId,
        string $clientSecretHash,
        string $name,
        string $scopes,
        string $grantTypes,
        ?string $redirectUri,
        bool $isActive,
    ): int {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO oauth_clients
                (client_id, client_secret_hash, name, scopes, grant_types, redirect_uri, is_active)
             VALUES
                (:client_id, :client_secret_hash, :name, :scopes, :grant_types, :redirect_uri, :is_active)'
        );
        $stmt->execute([
            'client_id' => $clientId,
            'client_secret_hash' => $clientSecretHash,
            'name' => trim($name),
            'scopes' => $scopes,
            'grant_types' => $grantTypes,
            'redirect_uri' => $redirectUri,
            'is_active' => $isActive ? 1 : 0,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

    public function updateClient(
        int $id,
        string $name,
        string $scopes,
        string $grantTypes,
        ?string $redirectUri,
        bool $isActive,
    ): void {
        $stmt = $this->pdo()->prepare(
            'UPDATE oauth_clients
             SET name = :name,
                 scopes = :scopes,
                 grant_types = :grant_types,
                 redirect_uri = :redirect_uri,
                 is_active = :is_active
             WHERE id = :id'
        );
        $stmt->execute([
            'name' => trim($name),
            'scopes' => $scopes,
            'grant_types' => $grantTypes,
            'redirect_uri' => $redirectUri,
            'is_active' => $isActive ? 1 : 0,
            'id' => $id,
        ]);
    }

    public function updateClientSecretHash(int $id, string $newSecretHash): void
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE oauth_clients SET client_secret_hash = :hash WHERE id = :id'
        );
        $stmt->execute([
            'hash' => $newSecretHash,
            'id' => $id,
        ]);
    }

    public function setClientActive(int $id, bool $isActive): void
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE oauth_clients SET is_active = :is_active WHERE id = :id'
        );
        $stmt->execute([
            'is_active' => $isActive ? 1 : 0,
            'id' => $id,
        ]);
    }

    public function deleteClient(int $id): void
    {
        $stmt = $this->pdo()->prepare('DELETE FROM oauth_clients WHERE id = :id');
        $stmt->execute(['id' => $id]);
    }

    public function createAccessToken(
        string $tokenHash,
        int $oauthClientId,
        string $scopes,
        string $expiresAtUtc,
    ): int {
        $stmt = $this->pdo()->prepare(
            'INSERT INTO oauth_access_tokens (token_hash, oauth_client_id, scopes, expires_at)
             VALUES (:token_hash, :oauth_client_id, :scopes, :expires_at)'
        );
        $stmt->execute([
            'token_hash' => $tokenHash,
            'oauth_client_id' => $oauthClientId,
            'scopes' => $scopes,
            'expires_at' => $expiresAtUtc,
        ]);

        return (int) $this->pdo()->lastInsertId();
    }

    public function findAccessTokenByHash(string $tokenHash): ?OAuthAccessToken
    {
        $stmt = $this->pdo()->prepare(
            'SELECT t.id, t.token_hash, t.oauth_client_id, t.scopes, t.expires_at, t.revoked_at, t.created_at,
                    c.client_id, c.name AS client_name, c.is_active AS client_is_active, c.scopes AS client_scopes
             FROM oauth_access_tokens t
             INNER JOIN oauth_clients c ON c.id = t.oauth_client_id
             WHERE t.token_hash = :token_hash
             LIMIT 1'
        );
        $stmt->execute(['token_hash' => $tokenHash]);
        $row = $stmt->fetch();

        return is_array($row) ? OAuthAccessToken::fromRow($row) : null;
    }

    /**
     * @return list<OAuthAccessToken>
     */
    public function findRecentTokens(int $limit = 50): array
    {
        $safeLimit = max(1, min(200, $limit));
        $stmt = $this->pdo()->prepare(
            'SELECT t.id, t.token_hash, t.oauth_client_id, t.scopes, t.expires_at, t.revoked_at, t.created_at,
                    c.client_id, c.name AS client_name, c.is_active AS client_is_active, c.scopes AS client_scopes
             FROM oauth_access_tokens t
             INNER JOIN oauth_clients c ON c.id = t.oauth_client_id
             ORDER BY t.id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $stmt->execute();

        $tokens = [];
        foreach ($stmt->fetchAll() as $row) {
            if (is_array($row)) {
                $tokens[] = OAuthAccessToken::fromRow($row);
            }
        }

        return $tokens;
    }

    public function revokeTokenById(int $tokenId): bool
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE oauth_access_tokens
             SET revoked_at = :revoked_at
             WHERE id = :id AND revoked_at IS NULL'
        );
        $stmt->execute([
            'revoked_at' => gmdate('Y-m-d H:i:s'),
            'id' => $tokenId,
        ]);

        return $stmt->rowCount() > 0;
    }

    public function revokeAllTokensForClient(int $oauthClientId): int
    {
        $stmt = $this->pdo()->prepare(
            'UPDATE oauth_access_tokens
             SET revoked_at = :revoked_at
             WHERE oauth_client_id = :oauth_client_id AND revoked_at IS NULL'
        );
        $stmt->execute([
            'revoked_at' => gmdate('Y-m-d H:i:s'),
            'oauth_client_id' => $oauthClientId,
        ]);

        return $stmt->rowCount();
    }

    public function purgeExpiredAndRevokedTokens(): int
    {
        $stmt = $this->pdo()->prepare(
            'DELETE FROM oauth_access_tokens
             WHERE expires_at <= :now_utc OR revoked_at IS NOT NULL'
        );
        $stmt->execute(['now_utc' => gmdate('Y-m-d H:i:s')]);

        return $stmt->rowCount();
    }

    private function pdo(): PDO
    {
        return $this->database->getConnection();
    }
}
