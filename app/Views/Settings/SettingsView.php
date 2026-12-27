<?php

declare(strict_types=1);

namespace App\Views\Settings;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class SettingsView extends BaseView
{
    /** @var list<string> */
    private const array COMMON_TIMEZONES = [
        'America/Sao_Paulo',
        'America/Fortaleza',
        'America/Manaus',
        'America/Recife',
        'America/Belem',
        'America/Cuiaba',
        'America/Rio_Branco',
        'UTC',
        'America/New_York',
        'Europe/Lisbon',
        'Europe/London',
    ];

    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param array<string, string> $settings
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderIndex(
        User $currentUser,
        array $settings,
        array $flashes = [],
        array $errors = [],
    ): string {
        $currentTz = $settings['timezone'] ?? 'America/Sao_Paulo';
        $timezoneOptions = self::COMMON_TIMEZONES;
        if ($currentTz !== '' && !in_array($currentTz, $timezoneOptions, true)) {
            $timezoneOptions[] = $currentTz;
        }

        return $this->layout->renderPanel(
            title: 'Configurações Globais',
            user: $currentUser,
            currentPath: '/admin/settings',
            contentRenderer: function () use ($settings, $timezoneOptions, $currentTz): void {
                echo '<section class="card card-wide">';
                echo '<h2 class="card-title">Configurações do Sistema</h2>';
                echo '<p class="card-subtitle">Estas configurações são persistidas em <code>app_settings</code> e aplicadas em tempo de execução pela Engine REST, OAuth2, sessões e validador de rotinas PHP.</p>';

                echo '<form method="post" action="' . $this->e($this->url('/admin/settings')) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<h3 class="section-heading">Identidade, Fuso Horário e Sessão</h3>';
                echo '<div class="form-grid-2">';

                echo '<div class="form-group">';
                echo '<label for="s_app_name">Nome da Aplicação</label>';
                echo '<input type="text" id="s_app_name" name="app_name" required maxlength="120" value="' . $this->e($settings['app_name'] ?? '') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_timezone">Fuso Horário (IANA)</label>';
                echo '<select id="s_timezone" name="timezone" required>';
                foreach ($timezoneOptions as $tz) {
                    $sel = $currentTz === $tz ? ' selected' : '';
                    echo '<option value="' . $this->e($tz) . '"' . $sel . '>' . $this->e($tz) . '</option>';
                }
                echo '</select>';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_session_idle">Timeout de Inatividade da Sessão (segundos)</label>';
                echo '<input type="number" id="s_session_idle" name="session_idle_timeout_seconds" min="300" max="86400" required value="' . $this->e($settings['session_idle_timeout_seconds'] ?? '1800') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_log_retention">Retenção de Logs da API (dias)</label>';
                echo '<input type="number" id="s_log_retention" name="log_retention_days" min="1" max="3650" required value="' . $this->e($settings['log_retention_days'] ?? '30') . '">';
                echo '</div>';

                echo '</div>';

                echo '<h3 class="section-heading">Rate Limiting e OAuth2</h3>';
                echo '<div class="form-grid-2">';

                echo '<div class="form-group">';
                echo '<label for="s_rate_limit">Rate Limit das APIs (requisições / minuto)</label>';
                echo '<input type="number" id="s_rate_limit" name="rate_limit_requests_per_minute" min="5" max="10000" required value="' . $this->e($settings['rate_limit_requests_per_minute'] ?? '60') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_login_attempts">Máx. Tentativas de Login (por 15 minutos)</label>';
                echo '<input type="number" id="s_login_attempts" name="login_max_attempts_per_15m" min="3" max="200" required value="' . $this->e($settings['login_max_attempts_per_15m'] ?? '10') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_oauth_ttl">TTL do Token de Acesso OAuth2 (segundos)</label>';
                echo '<input type="number" id="s_oauth_ttl" name="oauth_token_ttl_seconds" min="60" max="2592000" required value="' . $this->e($settings['oauth_token_ttl_seconds'] ?? '3600') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_max_payload">Tamanho Máximo de Payload JSON (KB)</label>';
                echo '<input type="number" id="s_max_payload" name="max_payload_kb" min="32" max="10240" required value="' . $this->e($settings['max_payload_kb'] ?? '1024') . '">';
                echo '</div>';

                echo '</div>';

                echo '<h3 class="section-heading">CORS Padrão da Engine REST</h3>';
                echo '<div class="form-grid-2">';

                echo '<div class="form-group">';
                echo '<label for="s_cors_origins">Access-Control-Allow-Origin</label>';
                echo '<input type="text" id="s_cors_origins" name="cors_allowed_origins" required maxlength="500" placeholder="* ou https://app.exemplo.com" value="' . $this->e($settings['cors_allowed_origins'] ?? '*') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_cors_methods">Access-Control-Allow-Methods</label>';
                echo '<input type="text" id="s_cors_methods" name="cors_allowed_methods" required maxlength="200" value="' . $this->e($settings['cors_allowed_methods'] ?? 'GET, POST, PUT, PATCH, DELETE, OPTIONS') . '">';
                echo '</div>';

                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_cors_headers">Access-Control-Allow-Headers</label>';
                echo '<input type="text" id="s_cors_headers" name="cors_allowed_headers" required maxlength="500" value="' . $this->e($settings['cors_allowed_headers'] ?? 'Authorization, Content-Type, Accept') . '">';
                echo '</div>';

                echo '<h3 class="section-heading">Execução de Rotinas PHP &amp; Upload</h3>';
                echo '<div class="form-grid-2">';

                echo '<div class="form-group">';
                echo '<label for="s_max_upload">Tamanho Máximo de Upload .php (KB)</label>';
                echo '<input type="number" id="s_max_upload" name="max_upload_kb" min="16" max="10240" required value="' . $this->e($settings['max_upload_kb'] ?? '512') . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_timeout">Timeout Máximo de Rotina PHP (segundos)</label>';
                echo '<input type="number" id="s_timeout" name="routine_timeout_seconds" min="1" max="120" required value="' . $this->e($settings['routine_timeout_seconds'] ?? '15') . '">';
                echo '</div>';

                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="s_blocked_fns">Funções PHP Bloqueadas (separadas por vírgula)</label>';
                echo '<textarea id="s_blocked_fns" name="blocked_php_functions" rows="3" spellcheck="false">' . $this->e($settings['blocked_php_functions'] ?? '') . '</textarea>';
                echo '<span class="text-muted-sm">Camada adicional de validação via análise de tokens. Em produção, configure também <code>disable_functions</code> e <code>open_basedir</code> no <code>php.ini</code>.</span>';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">Salvar Configurações</button>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
