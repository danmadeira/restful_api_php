<?php

declare(strict_types=1);

namespace App\Views\Install;

use App\Core\Csrf;
use App\Core\Security;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class InstallView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param array{
     *     canInstall: bool,
     *     checks: list<array{label: string, passed: bool, detail: string}>,
     *     envExists: bool,
     *     encryptionKeyValid: bool,
     *     dbConnected: bool
     * } $diagnostics
     * @param array<string, string> $oldInput
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderInstall(
        array $diagnostics,
        array $oldInput = [],
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->layout->renderPublic(
            title: 'Instalação Inicial',
            contentRenderer: function () use ($diagnostics, $oldInput): void {
                echo '<section class="card card-wide">';
                echo '<h2 class="card-title">Assistente de Instalação</h2>';
                echo '<p class="card-subtitle">Verifique os requisitos do servidor, configure o arquivo <code>.env</code> manualmente e crie a primeira conta de administrador.</p>';

                echo '<h3 class="section-heading">1. Diagnóstico do Ambiente</h3>';
                echo '<div class="table-wrapper">';
                echo '<table class="data-table">';
                echo '<thead><tr><th>Requisito</th><th>Status</th><th>Detalhes</th></tr></thead>';
                echo '<tbody>';
                foreach ($diagnostics['checks'] as $check) {
                    $badgeClass = $check['passed'] ? 'badge-success' : 'badge-danger';
                    $badgeText = $check['passed'] ? 'OK' : 'Pendente';

                    echo '<tr>';
                    echo '<td><strong>' . $this->e($check['label']) . '</strong></td>';
                    echo '<td><span class="badge ' . $badgeClass . '">' . $badgeText . '</span></td>';
                    echo '<td>' . $this->e($check['detail']) . '</td>';
                    echo '</tr>';
                }
                echo '</tbody></table>';
                echo '</div>';

                if (!$diagnostics['envExists'] || !$diagnostics['encryptionKeyValid']) {
                    echo '<div class="info-box">';
                    echo '<h4>Como preparar o arquivo <code>.env</code> manualmente</h4>';
                    echo '<ol>';
                    echo '<li>Copie <code>.env.example</code> para <code>.env</code> na raiz do projeto (acima de <code>public_html/</code>).</li>';
                    echo '<li>Gere uma chave AES-256-GCM válida (64 caracteres hexadecimais) executando no terminal:</li>';
                    echo '</ol>';
                    echo '<pre class="code-block">php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"</pre>';
                    echo '<p>Cole a chave gerada em <code>APP_ENCRYPTION_KEY</code>, informe as credenciais do banco principal (<code>DB_*</code>) e recarregue esta página.</p>';
                    echo '</div>';
                }

                if (!$diagnostics['canInstall']) {
                    echo '<div class="form-actions">';
                    echo '<a href="' . $this->e($this->url('/install')) . '" class="btn btn-primary">Revalidar Ambiente</a>';
                    echo '</div>';
                } else {
                    echo '<h3 class="section-heading">2. Criar Primeiro Administrador</h3>';
                    echo '<form method="post" action="' . $this->e($this->url('/install')) . '" class="stack-form">';
                    $this->echoCsrfField();

                    echo '<div class="form-group">';
                    echo '<label for="admin_name">Nome Completo</label>';
                    echo '<input type="text" id="admin_name" name="name" required maxlength="120" value="' . $this->e($oldInput['name'] ?? '') . '">';
                    echo '</div>';

                    echo '<div class="form-grid-2">';
                    echo '<div class="form-group">';
                    echo '<label for="admin_username">Login (usuário)</label>';
                    echo '<input type="text" id="admin_username" name="username" required minlength="3" maxlength="64" value="' . $this->e($oldInput['username'] ?? '') . '">';
                    echo '</div>';

                    echo '<div class="form-group">';
                    echo '<label for="admin_email">E-mail</label>';
                    echo '<input type="email" id="admin_email" name="email" required maxlength="191" value="' . $this->e($oldInput['email'] ?? '') . '">';
                    echo '</div>';
                    echo '</div>';

                    echo '<div class="form-grid-2">';
                    echo '<div class="form-group">';
                    echo '<label for="admin_password">Senha (mín. 8 caracteres)</label>';
                    echo '<input type="password" id="admin_password" name="password" required minlength="8" autocomplete="new-password">';
                    echo '</div>';

                    echo '<div class="form-group">';
                    echo '<label for="admin_password_confirm">Confirmar Senha</label>';
                    echo '<input type="password" id="admin_password_confirm" name="password_confirm" required minlength="8" autocomplete="new-password">';
                    echo '</div>';
                    echo '</div>';

                    echo '<div class="form-actions">';
                    echo '<button type="submit" class="btn btn-primary">Instalar Banco e Criar Administrador</button>';
                    echo '</div>';
                    echo '</form>';
                }

                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
