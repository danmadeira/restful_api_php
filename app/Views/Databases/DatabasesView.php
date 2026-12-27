<?php

declare(strict_types=1);

namespace App\Views\Databases;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\ApiDatabase;
use App\Models\User;
use App\Services\DatabaseConnectionService;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class DatabasesView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param list<ApiDatabase> $databases
     * @param array<string, string> $flashes
     */
    public function renderIndex(User $currentUser, array $databases, array $flashes = []): string
    {
        return $this->layout->renderPanel(
            title: 'Bancos de Dados das APIs',
            user: $currentUser,
            currentPath: '/admin/databases',
            contentRenderer: function () use ($databases, $currentUser): void {
                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Conexões MariaDB / MySQL das APIs</h2>';
                echo '<p class="card-subtitle">Bancos exclusivos para armazenar os dados manipulados pelas suas APIs (separados do banco principal do Builder). Senhas protegidas por AES-256-GCM.</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/databases/create')) . '" class="btn btn-primary btn-sm">+ Nova Conexão</a>';
                echo '</div>';

                if ($databases === []) {
                    echo '<p class="empty-state">Nenhuma conexão de banco cadastrada ainda. Clique em <strong>+ Nova Conexão</strong> para configurar ou criar um banco exclusivo para suas APIs.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>ID</th><th>Nome</th><th>Host:Porta</th><th>Banco</th><th>Usuário</th><th>Vínculos</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($databases as $db) {
                        $statusClass = $db->isActive ? 'badge-success' : 'badge-danger';
                        $statusText = $db->isActive ? 'Ativo' : 'Inativo';

                        echo '<tr>';
                        echo '<td>' . $this->e($db->id) . '</td>';
                        echo '<td><strong>' . $this->e($db->name) . '</strong></td>';
                        echo '<td><code>' . $this->e($db->host . ':' . $db->port) . '</code></td>';
                        echo '<td><code>' . $this->e($db->databaseName) . '</code></td>';
                        echo '<td>' . $this->e($db->username) . '</td>';
                        echo '<td><span class="badge badge-muted">' . $this->e($db->usageCount) . ' vínculo(s)</span></td>';
                        echo '<td><span class="badge ' . $statusClass . '">' . $statusText . '</span></td>';
                        echo '<td class="actions-cell">';

                        echo '<form method="post" action="' . $this->e($this->url('/admin/databases/' . $db->id . '/test')) . '" class="inline-form">';
                        $this->echoCsrfField();
                        echo '<button type="submit" class="btn btn-primary btn-xs">Testar Conexão</button>';
                        echo '</form>';

                        if ($currentUser->role->canUseSqlExecutor()) {
                            echo '<a href="' . $this->e($this->url('/admin/databases/' . $db->id . '/sql')) . '" class="btn btn-secondary btn-xs">Mini SQL</a>';
                        }

                        echo '<a href="' . $this->e($this->url('/admin/databases/' . $db->id . '/edit')) . '" class="btn btn-secondary btn-xs">Editar</a>';

                        $toggleLabel = $db->isActive ? 'Desativar' : 'Ativar';
                        echo '<form method="post" action="' . $this->e($this->url('/admin/databases/' . $db->id . '/toggle-status')) . '" class="inline-form">';
                        $this->echoCsrfField();
                        echo '<button type="submit" class="btn btn-secondary btn-xs">' . $toggleLabel . '</button>';
                        echo '</form>';

                        if ($db->usageCount === 0) {
                            echo '<form method="post" action="' . $this->e($this->url('/admin/databases/' . $db->id . '/delete')) . '" class="inline-form" data-confirm="Deseja realmente excluir esta conexão de banco de dados?">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-danger btn-xs">Excluir</button>';
                            echo '</form>';
                        } else {
                            echo '<span class="badge badge-muted">Em uso</span>';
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
        ?ApiDatabase $editingDb,
        array $formData = [],
        array $flashes = [],
        array $errors = [],
        bool $fallbackRequired = false,
        ?string $fallbackSql = null,
    ): string {
        $isEdit = $editingDb !== null;
        $title = $isEdit ? 'Editar Conexão de Banco' : 'Nova Conexão de Banco';
        $action = $isEdit
            ? '/admin/databases/' . $editingDb->id . '/edit'
            : '/admin/databases';

        $name = (string) ($formData['name'] ?? ($editingDb?->name ?? ''));
        $host = (string) ($formData['host'] ?? ($editingDb?->host ?? '127.0.0.1'));
        $port = (int) ($formData['port'] ?? ($editingDb?->port ?? 3306));
        $databaseName = (string) ($formData['database_name'] ?? ($editingDb?->databaseName ?? ''));
        $username = (string) ($formData['username'] ?? ($editingDb?->username ?? ''));
        $charset = (string) ($formData['charset'] ?? ($editingDb?->charset ?? 'utf8mb4'));
        $isActive = array_key_exists('is_active', $formData)
            ? (bool) $formData['is_active']
            : ($editingDb?->isActive ?? true);
        $attemptAutoCreate = (bool) ($formData['attempt_auto_create'] ?? false);

        $safeExampleDb = $this->security->isValidSqlIdentifier($databaseName) ? $databaseName : 'minha_api_db';
        $safeExampleCharset = array_key_exists($charset, DatabaseConnectionService::ALLOWED_CHARSETS) ? $charset : 'utf8mb4';
        $sampleSql = $fallbackSql
            ?? sprintf(
                'CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s;',
                $safeExampleDb,
                $safeExampleCharset,
                DatabaseConnectionService::ALLOWED_CHARSETS[$safeExampleCharset]
            );

        return $this->layout->renderPanel(
            title: $title,
            user: $currentUser,
            currentPath: '/admin/databases',
            contentRenderer: function () use (
                $isEdit,
                $action,
                $name,
                $host,
                $port,
                $databaseName,
                $username,
                $charset,
                $isActive,
                $attemptAutoCreate,
                $fallbackRequired,
                $sampleSql
            ): void {
                echo '<section class="card card-wide">';
                echo '<h2 class="card-title">' . ($isEdit ? 'Editar Conexão MariaDB / MySQL' : 'Cadastrar Banco de Dados da API') . '</h2>';
                echo '<p class="card-subtitle">Informe as credenciais do banco exclusivo da API. A senha será armazenada criptografada (AES-256-GCM) e nunca será exibida em texto claro.</p>';

                if ($fallbackRequired) {
                    echo '<div class="alert alert-warning" role="alert">';
                    echo '<div class="alert-text">';
                    echo '<strong>Criação automática indisponível neste servidor:</strong> siga as instruções manuais abaixo para criar o banco externamente e depois salve esta conexão desmarcando a opção de criação automática.';
                    echo '</div>';
                    echo '</div>';
                }

                echo '<form method="post" action="' . $this->e($this->url($action)) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="db_name_label">Nome Amigável da Conexão</label>';
                echo '<input type="text" id="db_name_label" name="name" required maxlength="120" placeholder="Ex.: Banco CRM Clientes" value="' . $this->e($name) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="db_database_name">Nome do Banco (Schema SQL)</label>';
                echo '<input type="text" id="db_database_name" name="database_name" required maxlength="64" pattern="[a-zA-Z0-9_]{1,64}" placeholder="Ex.: api_crm_dados" value="' . $this->e($databaseName) . '">';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="db_host">Host</label>';
                echo '<input type="text" id="db_host" name="host" required maxlength="255" value="' . $this->e($host) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="db_port">Porta TCP</label>';
                echo '<input type="number" id="db_port" name="port" required min="1" max="65535" value="' . $this->e($port) . '">';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="db_username">Usuário do Banco</label>';
                echo '<input type="text" id="db_username" name="username" required maxlength="128" autocomplete="off" value="' . $this->e($username) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="db_password">' . ($isEdit ? 'Nova Senha (deixe em branco para manter a atual)' : 'Senha do Banco') . '</label>';
                echo '<input type="password" id="db_password" name="password" autocomplete="new-password">';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="db_charset">Charset</label>';
                echo '<select id="db_charset" name="charset" required>';
                foreach (array_keys(DatabaseConnectionService::ALLOWED_CHARSETS) as $allowedCharset) {
                    $selected = $charset === $allowedCharset ? ' selected' : '';
                    echo '<option value="' . $this->e($allowedCharset) . '"' . $selected . '>' . $this->e($allowedCharset) . '</option>';
                }
                echo '</select>';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="db_is_active">Status</label>';
                echo '<select id="db_is_active" name="is_active">';
                echo '<option value="1"' . ($isActive ? ' selected' : '') . '>Ativo</option>';
                echo '<option value="0"' . (!$isActive ? ' selected' : '') . '>Inativo</option>';
                echo '</select>';
                echo '</div>';
                echo '</div>';

                if (!$isEdit) {
                    echo '<label class="checkbox-group">';
                    echo '<input type="checkbox" name="attempt_auto_create" value="1"' . ($attemptAutoCreate ? ' checked' : '') . '>';
                    echo '<span>Tentar criar o banco automaticamente no servidor MariaDB/MySQL (<code>CREATE DATABASE</code>) se o usuário possuir privilégio</span>';
                    echo '</label>';
                } else {
                    echo '<label class="checkbox-group">';
                    echo '<input type="checkbox" name="clear_password" value="1">';
                    echo '<span>Definir senha vazia para esta conexão (útil apenas em bancos locais sem senha)</span>';
                    echo '</label>';
                }

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">' . ($isEdit ? 'Salvar Alterações' : 'Salvar Conexão') . '</button>';
                echo '<a href="' . $this->e($this->url('/admin/databases')) . '" class="btn btn-secondary">Cancelar</a>';
                echo '</div>';

                echo '</form>';

                echo '<div class="info-box">';
                echo '<h4>Sem privilégio para criar bancos automaticamente? (Fallback Manual)</h4>';
                echo '<p>Em hospedagens compartilhadas (cPanel, Plesk, phpMyAdmin) o usuário do banco geralmente não possui permissão <code>CREATE DATABASE</code>. Nesse caso:</p>';
                echo '<ol>';
                echo '<li>Crie o banco manualmente no <strong>cPanel</strong>, <strong>phpMyAdmin</strong> ou terminal MySQL/MariaDB executando:</li>';
                echo '</ol>';
                echo '<pre class="code-block">' . $this->e($sampleSql) . '</pre>';
                echo '<ol start="2">';
                echo '<li>Associe o usuário do banco com privilégios sobre esse schema.</li>';
                echo '<li>Cadastre os dados de conexão acima (sem marcar a criação automática) e use o botão <strong>Testar Conexão</strong> na listagem.</li>';
                echo '</ol>';
                echo '</div>';

                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
