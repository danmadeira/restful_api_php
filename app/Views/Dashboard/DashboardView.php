<?php

declare(strict_types=1);

namespace App\Views\Dashboard;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class DashboardView extends BaseView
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
     *     active_endpoints: int,
     *     active_methods: int,
     *     active_oauth_clients: int,
     *     active_databases: int,
     *     active_users: int,
     *     requests_24h_total: int,
     *     requests_24h_success: int,
     *     requests_24h_error: int
     * } $metrics
     * @param list<array{
     *     id: int,
     *     action: string,
     *     entity_type: string,
     *     entity_id: ?string,
     *     ip_address: string,
     *     created_at: string,
     *     actor_name: string
     * }> $auditEvents
     * @param array<string, string> $flashes
     */
    public function renderDashboard(
        User $user,
        array $metrics,
        array $auditEvents = [],
        array $flashes = [],
    ): string {
        return $this->layout->renderPanel(
            title: 'Dashboard',
            user: $user,
            currentPath: '/admin/dashboard',
            contentRenderer: function () use ($user, $metrics, $auditEvents): void {
                echo '<section class="kpi-grid" aria-label="Resumo geral">';
                $this->echoKpiCard('Endpoints Ativos', (string) $metrics['active_endpoints'], 'Rotas sob /api/...');
                $this->echoKpiCard('Verbos Configurados', (string) $metrics['active_methods'], 'Métodos HTTP ativos');
                $this->echoKpiCard('Contas OAuth2', (string) $metrics['active_oauth_clients'], 'Clientes ativos');
                $this->echoKpiCard('Bancos Conectados', (string) $metrics['active_databases'], 'Bancos exclusivos de APIs');
                echo '</section>';

                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Requisições às APIs (últimas 24h)</h2>';
                echo '<p class="card-subtitle">Monitoramento de chamadas recebidas pela engine REST.</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/logs')) . '" class="btn btn-secondary btn-sm">Ver Logs</a>';
                echo '</div>';

                echo '<div class="metrics-strip">';
                echo '<div class="metric-pill"><span class="metric-label">Total 24h</span><strong class="metric-value">' . $this->e($metrics['requests_24h_total']) . '</strong></div>';
                echo '<div class="metric-pill metric-pill-success"><span class="metric-label">Sucesso (2xx/3xx)</span><strong class="metric-value">' . $this->e($metrics['requests_24h_success']) . '</strong></div>';
                echo '<div class="metric-pill metric-pill-danger"><span class="metric-label">Erros (4xx/5xx)</span><strong class="metric-value">' . $this->e($metrics['requests_24h_error']) . '</strong></div>';
                echo '</div>';
                echo '</section>';

                echo '<section class="card">';
                echo '<h2 class="card-title">Ações Rápidas</h2>';
                echo '<p class="card-subtitle">Atalhos disponíveis para o seu perfil (<strong>' . $this->e($user->role->label()) . '</strong>).</p>';
                echo '<div class="quick-actions">';
                echo '<a href="' . $this->e($this->url('/admin/endpoints')) . '" class="btn btn-primary btn-sm">Endpoints &amp; Rotinas</a>';
                if ($user->role->canManageDatabases()) {
                    echo '<a href="' . $this->e($this->url('/admin/databases')) . '" class="btn btn-secondary btn-sm">Bancos de Dados</a>';
                }
                if ($user->role->canManageOAuth()) {
                    echo '<a href="' . $this->e($this->url('/admin/oauth')) . '" class="btn btn-secondary btn-sm">Contas OAuth2</a>';
                }
                if ($user->role->canManageUsers()) {
                    echo '<a href="' . $this->e($this->url('/admin/users')) . '" class="btn btn-secondary btn-sm">Usuários (' . $this->e($metrics['active_users']) . ' ativos)</a>';
                }
                echo '<a href="' . $this->e($this->url('/admin/docs')) . '" class="btn btn-secondary btn-sm">Documentação API</a>';
                echo '</div>';
                echo '</section>';

                if ($user->role->canViewAuditLogs()) {
                    echo '<section class="card">';
                    echo '<div class="card-header-row">';
                    echo '<div>';
                    echo '<h2 class="card-title">Últimos Eventos de Auditoria</h2>';
                    echo '<p class="card-subtitle">Ações administrativas recentes registradas no painel (visível apenas para administradores).</p>';
                    echo '</div>';
                    echo '<a href="' . $this->e($this->url('/admin/logs')) . '" class="btn btn-secondary btn-sm">Auditoria Completa</a>';
                    echo '</div>';

                    if ($auditEvents === []) {
                        echo '<p class="empty-state">Nenhum evento de auditoria registrado ainda.</p>';
                    } else {
                        echo '<div class="table-wrapper">';
                        echo '<table class="data-table">';
                        echo '<thead><tr><th>Data (UTC)</th><th>Usuário</th><th>Ação</th><th>Entidade</th><th>IP</th></tr></thead>';
                        echo '<tbody>';
                        foreach ($auditEvents as $event) {
                            $entityLabel = $event['entity_type'];
                            if ($event['entity_id'] !== null && $event['entity_id'] !== '') {
                                $entityLabel .= ' #' . $event['entity_id'];
                            }

                            echo '<tr>';
                            echo '<td>' . $this->e($event['created_at']) . '</td>';
                            echo '<td>' . $this->e($event['actor_name']) . '</td>';
                            echo '<td><code>' . $this->e($event['action']) . '</code></td>';
                            echo '<td>' . $this->e($entityLabel) . '</td>';
                            echo '<td>' . $this->e($event['ip_address']) . '</td>';
                            echo '</tr>';
                        }
                        echo '</tbody></table>';
                        echo '</div>';
                    }

                    echo '</section>';
                }
            },
            flashes: $flashes,
        );
    }

    private function echoKpiCard(string $label, string $value, string $hint): void
    {
        echo '<article class="kpi-card">';
        echo '<span class="kpi-label">' . $this->e($label) . '</span>';
        echo '<strong class="kpi-value">' . $this->e($value) . '</strong>';
        echo '<span class="kpi-hint">' . $this->e($hint) . '</span>';
        echo '</article>';
    }
}
