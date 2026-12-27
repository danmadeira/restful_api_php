<?php

declare(strict_types=1);

namespace App\Views\Auth;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class AuthView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderLogin(
        string $oldLogin = '',
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->layout->renderPublic(
            title: 'Entrar',
            contentRenderer: function () use ($oldLogin): void {
                echo '<section class="card card-narrow">';
                echo '<h2 class="card-title">Acesso ao Painel</h2>';
                echo '<p class="card-subtitle">Informe seu usuário ou e-mail e sua senha para continuar.</p>';

                echo '<form method="post" action="' . $this->e($this->url('/login')) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="login">Usuário ou E-mail</label>';
                echo '<input type="text" id="login" name="login" required autofocus autocomplete="username" value="' . $this->e($oldLogin) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="password">Senha</label>';
                echo '<input type="password" id="password" name="password" required autocomplete="current-password">';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary btn-block">Entrar</button>';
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
    public function renderChangePassword(
        User $user,
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->layout->renderPanel(
            title: 'Alterar Minha Senha',
            user: $user,
            currentPath: '/admin/profile/password',
            contentRenderer: function () use ($user): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">Segurança da Conta</h2>';
                echo '<p class="card-subtitle">Conta conectada: <strong>' . $this->e($user->username) . '</strong> (' . $this->e($user->email) . ').</p>';

                echo '<form method="post" action="' . $this->e($this->url('/admin/profile/password')) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="current_password">Senha Atual</label>';
                echo '<input type="password" id="current_password" name="current_password" required autocomplete="current-password">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="new_password">Nova Senha (mínimo 8 caracteres)</label>';
                echo '<input type="password" id="new_password" name="new_password" required minlength="8" autocomplete="new-password">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="confirm_password">Confirmar Nova Senha</label>';
                echo '<input type="password" id="confirm_password" name="confirm_password" required minlength="8" autocomplete="new-password">';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">Atualizar Senha</button>';
                echo '<a href="' . $this->e($this->url('/admin/dashboard')) . '" class="btn btn-secondary">Voltar</a>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
