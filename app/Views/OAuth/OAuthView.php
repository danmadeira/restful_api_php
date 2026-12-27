<?php

declare(strict_types=1);

namespace App\Views\OAuth;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\OAuthAccessToken;
use App\Models\OAuthClient;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class OAuthView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
        private readonly string $appUrl = 'http://localhost:8000',
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param list<OAuthClient> $clients
     * @param list<OAuthAccessToken> $recentTokens
     * @param ?array{client_id: string, client_secret: string, name: string} $oneTimeSecret
     * @param array<string, string> $flashes
     */
    public function renderIndex(
        User $currentUser,
        array $clients,
        array $recentTokens,
        ?array $oneTimeSecret = null,
        array $flashes = [],
    ): string {
        return $this->layout->renderPanel(
            title: 'Contas e Tokens OAuth2',
            user: $currentUser,
            currentPath: '/admin/oauth',
            contentRenderer: function () use ($clients, $recentTokens, $oneTimeSecret): void {
                if ($oneTimeSecret !== null) {
                    $curlExample = sprintf(
                        "curl -X POST '%s/oauth/token' \\\n  -u '%s:%s' \\\n  -d 'grant_type=client_credentials'",
                        rtrim($this->appUrl, '/'),
                        $oneTimeSecret['client_id'],
                        $oneTimeSecret['client_secret']
                    );

                    echo '<section class="card">';
                    echo '<div class="alert alert-warning" role="alert">';
                    echo '<div class="alert-text">';
                    echo '<strong>Guarde o Client Secret agora (exibição única):</strong> ';
                    echo 'por segurança, o segredo da conta <strong>' . $this->e($oneTimeSecret['name']) . '</strong> é armazenado apenas como hash Argon2id e não poderá ser visualizado novamente.';
                    echo '</div>';
                    echo '</div>';

                    echo '<div class="info-box">';
                    echo '<p><strong>Client ID:</strong> <code>' . $this->e($oneTimeSecret['client_id']) . '</code></p>';
                    echo '<p><strong>Client Secret:</strong> <code>' . $this->e($oneTimeSecret['client_secret']) . '</code></p>';
                    echo '<p><strong>Exemplo de emissão de token (<code>POST /oauth/token</code>):</strong></p>';
                    echo '<pre class="code-block">' . $this->e($curlExample) . '</pre>';
                    echo '</div>';
                    echo '</section>';
                }

                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Contas OAuth2 (Clientes de API)</h2>';
                echo '<p class="card-subtitle">Gerencie credenciais para autenticação <code>client_credentials</code> no endpoint público <code>POST /oauth/token</code>.</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/oauth/create')) . '" class="btn btn-primary btn-sm">+ Nova Conta OAuth2</a>';
                echo '</div>';

                if ($clients === []) {
                    echo '<p class="empty-state">Nenhuma conta OAuth2 cadastrada ainda. Crie uma conta para emitir tokens Bearer para suas APIs.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>ID</th><th>Nome</th><th>Client ID</th><th>Escopos</th><th>Tokens Ativos</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($clients as $client) {
                        $statusClass = $client->isActive ? 'badge-success' : 'badge-danger';
                        $statusText = $client->isActive ? 'Ativo' : 'Inativo';

                        echo '<tr>';
                        echo '<td>' . $this->e($client->id) . '</td>';
                        echo '<td><strong>' . $this->e($client->name) . '</strong></td>';
                        echo '<td><code>' . $this->e($client->clientId) . '</code></td>';
                        echo '<td><code>' . $this->e($client->scopes) . '</code></td>';
                        echo '<td><span class="badge badge-muted">' . $this->e($client->activeTokenCount) . '</span></td>';
                        echo '<td><span class="badge ' . $statusClass . '">' . $statusText . '</span></td>';
                        echo '<td class="actions-cell">';

                        echo '<a href="' . $this->e($this->url('/admin/oauth/' . $client->id . '/edit')) . '" class="btn btn-secondary btn-xs">Editar</a>';

                        echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/' . $client->id . '/regenerate-secret')) . '" class="inline-form" data-confirm="Regenerar o client_secret invalidará o segredo atual imediatamente. Deseja continuar?">';
                        $this->echoCsrfField();
                        echo '<button type="submit" class="btn btn-secondary btn-xs">Regenerar Secret</button>';
                        echo '</form>';

                        $toggleLabel = $client->isActive ? 'Desativar' : 'Ativar';
                        echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/' . $client->id . '/toggle-status')) . '" class="inline-form">';
                        $this->echoCsrfField();
                        echo '<button type="submit" class="btn btn-secondary btn-xs">' . $toggleLabel . '</button>';
                        echo '</form>';

                        if ($client->activeTokenCount > 0) {
                            echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/' . $client->id . '/revoke-tokens')) . '" class="inline-form" data-confirm="Revogar todos os tokens ativos desta conta OAuth2?">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-secondary btn-xs">Revogar Tokens</button>';
                            echo '</form>';
                        }

                        echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/' . $client->id . '/delete')) . '" class="inline-form" data-confirm="Excluir esta conta OAuth2 e todos os tokens emitidos para ela?">';
                        $this->echoCsrfField();
                        echo '<button type="submit" class="btn btn-danger btn-xs">Excluir</button>';
                        echo '</form>';

                        echo '</td>';
                        echo '</tr>';
                    }

                    echo '</tbody></table>';
                    echo '</div>';
                }

                echo '</section>';

                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Tokens de Acesso Recentes</h2>';
                echo '<p class="card-subtitle">Tokens opacos armazenados exclusivamente como hash SHA-256. Expirações em UTC.</p>';
                echo '</div>';
                echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/tokens/purge-expired')) . '" class="inline-form" data-confirm="Remover permanentemente todos os tokens expirados ou revogados?">';
                $this->echoCsrfField();
                echo '<button type="submit" class="btn btn-secondary btn-sm">Limpar Expirados / Revogados</button>';
                echo '</form>';
                echo '</div>';

                if ($recentTokens === []) {
                    echo '<p class="empty-state">Nenhum token de acesso emitido até o momento.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>ID</th><th>Cliente</th><th>Escopos</th><th>Emitido em (UTC)</th><th>Expira em (UTC)</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($recentTokens as $token) {
                        if ($token->isRevoked()) {
                            $badgeClass = 'badge-danger';
                            $badgeText = 'Revogado';
                        } elseif ($token->isExpired()) {
                            $badgeClass = 'badge-muted';
                            $badgeText = 'Expirado';
                        } elseif (!$token->clientIsActive) {
                            $badgeClass = 'badge-danger';
                            $badgeText = 'Cliente Inativo';
                        } else {
                            $badgeClass = 'badge-success';
                            $badgeText = 'Ativo';
                        }

                        echo '<tr>';
                        echo '<td>' . $this->e($token->id) . '</td>';
                        echo '<td><strong>' . $this->e($token->clientName) . '</strong><br><code>' . $this->e($token->clientIdentifier) . '</code></td>';
                        echo '<td><code>' . $this->e($token->scopes) . '</code></td>';
                        echo '<td>' . $this->e($token->createdAt) . '</td>';
                        echo '<td>' . $this->e($token->expiresAt) . '</td>';
                        echo '<td><span class="badge ' . $badgeClass . '">' . $badgeText . '</span></td>';
                        echo '<td class="actions-cell">';

                        if (!$token->isRevoked() && !$token->isExpired()) {
                            echo '<form method="post" action="' . $this->e($this->url('/admin/oauth/tokens/' . $token->id . '/revoke')) . '" class="inline-form" data-confirm="Revogar imediatamente este token de acesso?">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-danger btn-xs">Revogar</button>';
                            echo '</form>';
                        } else {
                            echo '<span class="badge badge-muted">&mdash;</span>';
                        }

                        echo '</td>';
                        echo '</tr>';
                    }

                    echo '</tbody></table>';
                    echo '</div>';
                }

                echo '</section>';
            },
            flashes: $flashes,
        );
    }

    /**
     * @param array<string, mixed> $formData
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderForm(
        User $currentUser,
        ?OAuthClient $editingClient,
        array $formData = [],
        array $flashes = [],
        array $errors = [],
    ): string {
        $isEdit = $editingClient !== null;
        $title = $isEdit ? 'Editar Conta OAuth2' : 'Nova Conta OAuth2';
        $action = $isEdit
            ? '/admin/oauth/' . $editingClient->id . '/edit'
            : '/admin/oauth';

        $name = (string) ($formData['name'] ?? ($editingClient?->name ?? ''));
        $scopes = (string) ($formData['scopes'] ?? ($editingClient?->scopes ?? 'read write'));
        $grantTypes = (string) ($formData['grant_types'] ?? ($editingClient?->grantTypes ?? 'client_credentials'));
        $redirectUri = (string) ($formData['redirect_uri'] ?? ($editingClient?->redirectUri ?? ''));
        $isActive = array_key_exists('is_active', $formData)
            ? (bool) $formData['is_active']
            : ($editingClient?->isActive ?? true);

        return $this->layout->renderPanel(
            title: $title,
            user: $currentUser,
            currentPath: '/admin/oauth',
            contentRenderer: function () use ($isEdit, $editingClient, $action, $name, $scopes, $grantTypes, $redirectUri, $isActive): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">' . ($isEdit ? 'Atualizar Conta OAuth2' : 'Cadastrar Conta OAuth2') . '</h2>';
                echo '<p class="card-subtitle">' . ($isEdit
                    ? 'Client ID: <code>' . $this->e($editingClient->clientId) . '</code>. Para alterar o segredo, use "Regenerar Secret" na listagem.'
                    : 'O Client ID e o Client Secret serão gerados automaticamente. O segredo será exibido uma única vez após salvar.') . '</p>';

                echo '<form method="post" action="' . $this->e($this->url($action)) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="oauth_name">Nome da Conta / Integração</label>';
                echo '<input type="text" id="oauth_name" name="name" required maxlength="120" placeholder="Ex.: Integração Mobile App" value="' . $this->e($name) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="oauth_scopes">Escopos Permitidos (separados por espaço)</label>';
                echo '<input type="text" id="oauth_scopes" name="scopes" required maxlength="255" placeholder="Ex.: read write clients:read" value="' . $this->e($scopes) . '">';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="oauth_grant_types">Grant Types</label>';
                echo '<input type="text" id="oauth_grant_types" name="grant_types" required maxlength="120" value="' . $this->e($grantTypes) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="oauth_is_active">Status</label>';
                echo '<select id="oauth_is_active" name="is_active">';
                echo '<option value="1"' . ($isActive ? ' selected' : '') . '>Ativo</option>';
                echo '<option value="0"' . (!$isActive ? ' selected' : '') . '>Inativo</option>';
                echo '</select>';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="oauth_redirect_uri">Redirect URI (opcional, reservado para fluxos futuros)</label>';
                echo '<input type="url" id="oauth_redirect_uri" name="redirect_uri" maxlength="500" placeholder="https://app.exemplo.com/callback" value="' . $this->e($redirectUri) . '">';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">' . ($isEdit ? 'Salvar Alterações' : 'Criar Conta e Gerar Credenciais') . '</button>';
                echo '<a href="' . $this->e($this->url('/admin/oauth')) . '" class="btn btn-secondary">Cancelar</a>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
