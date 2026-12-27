<?php

declare(strict_types=1);

namespace App\Views\Users;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\User;
use App\Models\UserRole;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class UsersView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param list<User> $users
     * @param array<string, string> $flashes
     */
    public function renderIndex(User $currentUser, array $users, array $flashes = []): string
    {
        return $this->layout->renderPanel(
            title: 'Administração de Usuários',
            user: $currentUser,
            currentPath: '/admin/users',
            contentRenderer: function () use ($currentUser, $users): void {
                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Usuários do Painel</h2>';
                echo '<p class="card-subtitle">Gerencie contas, perfis RBAC, status e redefinições de senha.</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/users/create')) . '" class="btn btn-primary btn-sm">+ Novo Usuário</a>';
                echo '</div>';

                if ($users === []) {
                    echo '<p class="empty-state">Nenhum usuário encontrado.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>ID</th><th>Nome</th><th>Login</th><th>E-mail</th><th>Perfil</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($users as $item) {
                        $isSelf = $item->id === $currentUser->id;
                        $statusClass = $item->isActive ? 'badge-success' : 'badge-danger';
                        $statusText = $item->isActive ? 'Ativo' : 'Inativo';

                        echo '<tr>';
                        echo '<td>' . $this->e($item->id) . '</td>';
                        echo '<td><strong>' . $this->e($item->name) . '</strong>';
                        if ($isSelf) {
                            echo ' <span class="badge badge-muted">Você</span>';
                        }
                        echo '</td>';
                        echo '<td><code>' . $this->e($item->username) . '</code></td>';
                        echo '<td>' . $this->e($item->email) . '</td>';
                        echo '<td><span class="badge badge-role">' . $this->e($item->role->label()) . '</span></td>';
                        echo '<td><span class="badge ' . $statusClass . '">' . $statusText . '</span></td>';
                        echo '<td class="actions-cell">';

                        echo '<a href="' . $this->e($this->url('/admin/users/' . $item->id . '/edit')) . '" class="btn btn-secondary btn-xs">Editar</a>';

                        if ($isSelf) {
                            echo '<a href="' . $this->e($this->url('/admin/profile/password')) . '" class="btn btn-secondary btn-xs">Alterar Minha Senha</a>';
                        } else {
                            echo '<a href="' . $this->e($this->url('/admin/users/' . $item->id . '/reset-password')) . '" class="btn btn-secondary btn-xs">Redefinir Senha</a>';

                            $toggleLabel = $item->isActive ? 'Desativar' : 'Ativar';
                            echo '<form method="post" action="' . $this->e($this->url('/admin/users/' . $item->id . '/toggle-status')) . '" class="inline-form">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-secondary btn-xs">' . $toggleLabel . '</button>';
                            echo '</form>';

                            echo '<form method="post" action="' . $this->e($this->url('/admin/users/' . $item->id . '/delete')) . '" class="inline-form" data-confirm="Deseja realmente excluir este usuário? Esta ação não pode ser desfeita.">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-danger btn-xs">Excluir</button>';
                            echo '</form>';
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
        ?User $editingUser,
        array $formData = [],
        array $flashes = [],
        array $errors = [],
    ): string {
        $isEdit = $editingUser !== null;
        $isSelf = $editingUser !== null && $editingUser->id === $currentUser->id;
        $title = $isEdit ? 'Editar Usuário' : 'Novo Usuário';
        $action = $isEdit
            ? '/admin/users/' . $editingUser->id . '/edit'
            : '/admin/users';

        $name = (string) ($formData['name'] ?? ($editingUser?->name ?? ''));
        $username = (string) ($formData['username'] ?? ($editingUser?->username ?? ''));
        $email = (string) ($formData['email'] ?? ($editingUser?->email ?? ''));
        $roleValue = (string) ($formData['role'] ?? ($editingUser?->role->value ?? UserRole::Developer->value));
        $isActive = array_key_exists('is_active', $formData)
            ? (bool) $formData['is_active']
            : ($editingUser?->isActive ?? true);

        return $this->layout->renderPanel(
            title: $title,
            user: $currentUser,
            currentPath: '/admin/users',
            contentRenderer: function () use ($isEdit, $isSelf, $action, $name, $username, $email, $roleValue, $isActive): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">' . ($isEdit ? 'Atualizar Dados do Usuário' : 'Cadastrar Novo Usuário') . '</h2>';
                echo '<p class="card-subtitle">Defina as credenciais e o perfil RBAC de acesso ao painel.</p>';

                if ($isSelf) {
                    echo '<div class="info-box">';
                    echo '<strong>Nota de segurança:</strong> você está editando a própria conta. Por proteção, seu perfil de administrador e status ativo não podem ser removidos aqui.';
                    echo '</div>';
                }

                echo '<form method="post" action="' . $this->e($this->url($action)) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="user_name">Nome Completo</label>';
                echo '<input type="text" id="user_name" name="name" required maxlength="120" value="' . $this->e($name) . '">';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="user_username">Login (usuário)</label>';
                echo '<input type="text" id="user_username" name="username" required minlength="3" maxlength="64" value="' . $this->e($username) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="user_email">E-mail</label>';
                echo '<input type="email" id="user_email" name="email" required maxlength="191" value="' . $this->e($email) . '">';
                echo '</div>';
                echo '</div>';

                if (!$isEdit) {
                    echo '<div class="form-grid-2">';
                    echo '<div class="form-group">';
                    echo '<label for="user_password">Senha (mín. 8 caracteres)</label>';
                    echo '<input type="password" id="user_password" name="password" required minlength="8" autocomplete="new-password">';
                    echo '</div>';

                    echo '<div class="form-group">';
                    echo '<label for="user_password_confirm">Confirmar Senha</label>';
                    echo '<input type="password" id="user_password_confirm" name="password_confirm" required minlength="8" autocomplete="new-password">';
                    echo '</div>';
                    echo '</div>';
                }

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="user_role">Perfil (RBAC)</label>';
                echo '<select id="user_role" name="role" required>';
                foreach (UserRole::cases() as $case) {
                    $selected = $roleValue === $case->value ? ' selected' : '';
                    echo '<option value="' . $this->e($case->value) . '"' . $selected . '>' . $this->e($case->label()) . '</option>';
                }
                echo '</select>';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="user_is_active">Status da Conta</label>';
                echo '<select id="user_is_active" name="is_active">';
                echo '<option value="1"' . ($isActive ? ' selected' : '') . '>Ativo</option>';
                echo '<option value="0"' . (!$isActive ? ' selected' : '') . '>Inativo</option>';
                echo '</select>';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">' . ($isEdit ? 'Salvar Alterações' : 'Criar Usuário') . '</button>';
                echo '<a href="' . $this->e($this->url('/admin/users')) . '" class="btn btn-secondary">Cancelar</a>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }

    /**
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderResetPassword(
        User $currentUser,
        User $targetUser,
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->layout->renderPanel(
            title: 'Redefinir Senha de Usuário',
            user: $currentUser,
            currentPath: '/admin/users',
            contentRenderer: function () use ($targetUser): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">Redefinir Senha</h2>';
                echo '<p class="card-subtitle">Definindo nova senha para <strong>' . $this->e($targetUser->name) . '</strong> (<code>' . $this->e($targetUser->username) . '</code>).</p>';

                echo '<form method="post" action="' . $this->e($this->url('/admin/users/' . $targetUser->id . '/reset-password')) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="reset_new_password">Nova Senha (mín. 8 caracteres)</label>';
                echo '<input type="password" id="reset_new_password" name="new_password" required minlength="8" autocomplete="new-password">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="reset_confirm_password">Confirmar Nova Senha</label>';
                echo '<input type="password" id="reset_confirm_password" name="confirm_password" required minlength="8" autocomplete="new-password">';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">Redefinir Senha</button>';
                echo '<a href="' . $this->e($this->url('/admin/users')) . '" class="btn btn-secondary">Voltar</a>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
