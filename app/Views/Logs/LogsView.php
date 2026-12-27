<?php

declare(strict_types=1);

namespace App\Views\Logs;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\ApiEndpointMethod;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class LogsView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    public function renderForbidden(User $currentUser, string $message): string
    {
        return $this->layout->renderPanel(
            title: 'Acesso Negado — Logs',
            user: $currentUser,
            currentPath: '/admin/logs',
            contentRenderer: function () use ($message): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">403 — Acesso Negado</h2>';
                echo '<p class="card-subtitle">' . $this->e($message) . '</p>';
                echo '<a href="' . $this->e($this->url('/admin/logs?tab=requests')) . '" class="btn btn-secondary btn-sm">Voltar para Logs de Requisições</a>';
                echo '</section>';
            },
        );
    }

    /**
     * @param ?array{
     *     items: list<array<string, mixed>>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{path: string, http_method: string, status: string, client_id: string, date_from: string, date_to: string}
     * } $requestLogsData
     * @param ?array{
     *     allowed: bool,
     *     items: list<array<string, mixed>>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{action: string, entity_type: string, username: string, date_from: string, date_to: string}
     * } $auditLogsData
     * @param list<array{name: string, size_bytes: int, modified_at: string}> $errorFiles
     * @param ?array{
     *     allowed: bool,
     *     valid: bool,
     *     entries: list<array{timestamp: string, level: string, message: string, context_json: ?string}>,
     *     error: ?string
     * } $errorLogContent
     * @param array<string, string> $flashes
     */
    public function renderIndex(
        User $currentUser,
        string $activeTab,
        int $retentionDays,
        ?array $requestLogsData = null,
        ?array $auditLogsData = null,
        array $errorFiles = [],
        ?string $selectedErrorFile = null,
        ?array $errorLogContent = null,
        array $flashes = [],
    ): string {
        $canViewAudit = $currentUser->role->canViewAuditLogs();
        $canViewErrors = $currentUser->role->canViewErrorLogs();
        $canPurge = $currentUser->role->canManageSettings();

        return $this->layout->renderPanel(
            title: 'Logs & Auditoria',
            user: $currentUser,
            currentPath: '/admin/logs',
            contentRenderer: function () use (
                $activeTab,
                $retentionDays,
                $requestLogsData,
                $auditLogsData,
                $errorFiles,
                $selectedErrorFile,
                $errorLogContent,
                $canViewAudit,
                $canViewErrors,
                $canPurge
            ): void {
                echo '<nav class="tab-bar" aria-label="Categorias de logs">';
                $this->echoTabLink('/admin/logs?tab=requests', 'Requisições da API', $activeTab === 'requests');
                if ($canViewAudit) {
                    $this->echoTabLink('/admin/logs?tab=audit', 'Auditoria do Painel', $activeTab === 'audit');
                }
                if ($canViewErrors) {
                    $this->echoTabLink('/admin/logs?tab=errors', 'Logs de Erro do Sistema', $activeTab === 'errors');
                }
                echo '</nav>';

                if ($activeTab === 'requests' && $requestLogsData !== null) {
                    $this->renderApiRequestsTab($requestLogsData, $retentionDays, $canPurge);
                } elseif ($activeTab === 'audit' && $auditLogsData !== null) {
                    $this->renderAuditTab($auditLogsData);
                } elseif ($activeTab === 'errors') {
                    $this->renderErrorsTab($errorFiles, $selectedErrorFile, $errorLogContent);
                }
            },
            flashes: $flashes,
        );
    }

    private function echoTabLink(string $href, string $label, bool $isActive): void
    {
        $class = $isActive ? 'tab-link active' : 'tab-link';
        echo '<a href="' . $this->e($this->url($href)) . '" class="' . $class . '">' . $this->e($label) . '</a>';
    }

    /**
     * @param array{
     *     items: list<array<string, mixed>>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{path: string, http_method: string, status: string, client_id: string, date_from: string, date_to: string}
     * } $data
     */
    private function renderApiRequestsTab(array $data, int $retentionDays, bool $canPurge): void
    {
        $f = $data['filters'];

        echo '<section class="card">';
        echo '<div class="card-header-row">';
        echo '<div>';
        echo '<h2 class="card-title">Logs de Requisições das APIs</h2>';
        echo '<p class="card-subtitle">Total encontrado: <strong>' . $this->e($data['total']) . '</strong> registro(s). Política de retenção atual: <strong>' . $this->e($retentionDays) . ' dia(s)</strong>.</p>';
        echo '</div>';

        if ($canPurge) {
            echo '<div class="actions-cell">';
            echo '<form method="post" action="' . $this->e($this->url('/admin/logs/purge')) . '" class="inline-form" data-confirm="Remover logs de requisições mais antigos que ' . $this->e($retentionDays) . ' dia(s)?">';
            $this->echoCsrfField();
            echo '<input type="hidden" name="mode" value="retention">';
            echo '<button type="submit" class="btn btn-secondary btn-sm">Expurgar &gt; ' . $this->e($retentionDays) . ' dias</button>';
            echo '</form>';

            echo '<form method="post" action="' . $this->e($this->url('/admin/logs/purge')) . '" class="inline-form" data-confirm="ATENÇÃO: Deseja apagar TODOS os registros de logs de requisições da API?">';
            $this->echoCsrfField();
            echo '<input type="hidden" name="mode" value="all">';
            echo '<button type="submit" class="btn btn-danger btn-sm">Limpar Tudo</button>';
            echo '</form>';
            echo '</div>';
        }
        echo '</div>';

        echo '<form method="get" action="' . $this->e($this->url('/admin/logs')) . '" class="filter-bar">';
        echo '<input type="hidden" name="tab" value="requests">';

        echo '<div class="form-group">';
        echo '<label for="f_path">Rota / Path</label>';
        echo '<input type="text" id="f_path" name="path" placeholder="/api/v1/..." value="' . $this->e($f['path']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="f_method">Verbo HTTP</label>';
        echo '<select id="f_method" name="http_method">';
        echo '<option value="">Todos</option>';
        foreach (ApiEndpointMethod::ALLOWED_HTTP_METHODS as $verb) {
            $sel = $f['http_method'] === $verb ? ' selected' : '';
            echo '<option value="' . $this->e($verb) . '"' . $sel . '>' . $this->e($verb) . '</option>';
        }
        echo '</select>';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="f_status">Status HTTP</label>';
        echo '<select id="f_status" name="status">';
        $statusOptions = [
            '' => 'Todos',
            '2xx' => '2xx (Sucesso)',
            '3xx' => '3xx (Redirecionamento)',
            '4xx' => '4xx (Erro do Cliente)',
            '5xx' => '5xx (Erro do Servidor)',
            '401' => '401 (Não autorizado)',
            '403' => '403 (Proibido)',
            '404' => '404 (Não encontrado)',
            '429' => '429 (Rate limit)',
            '500' => '500 (Erro interno)',
            '503' => '503 (Indisponível)',
        ];
        foreach ($statusOptions as $val => $label) {
            $sel = $f['status'] === $val ? ' selected' : '';
            echo '<option value="' . $this->e($val) . '"' . $sel . '>' . $this->e($label) . '</option>';
        }
        echo '</select>';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="f_client_id">OAuth2 Client ID</label>';
        echo '<input type="text" id="f_client_id" name="client_id" placeholder="cli_..." value="' . $this->e($f['client_id']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="f_date_from">Data inicial (UTC)</label>';
        echo '<input type="date" id="f_date_from" name="date_from" value="' . $this->e($f['date_from']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="f_date_to">Data final (UTC)</label>';
        echo '<input type="date" id="f_date_to" name="date_to" value="' . $this->e($f['date_to']) . '">';
        echo '</div>';

        echo '<div class="filter-actions">';
        echo '<button type="submit" class="btn btn-primary btn-sm">Filtrar</button>';
        echo '<a href="' . $this->e($this->url('/admin/logs?tab=requests')) . '" class="btn btn-secondary btn-sm">Limpar</a>';
        echo '</div>';
        echo '</form>';

        if ($data['items'] === []) {
            echo '<p class="empty-state">Nenhum registro de requisição encontrado com os filtros aplicados.</p>';
        } else {
            echo '<div class="table-wrapper">';
            echo '<table class="data-table">';
            echo '<thead><tr><th>Data (UTC)</th><th>Verbo</th><th>Rota</th><th>Status</th><th>Duração</th><th>OAuth2 Client</th><th>IP</th></tr></thead>';
            echo '<tbody>';
            foreach ($data['items'] as $row) {
                $status = (int) ($row['http_status'] ?? 0);
                $statusClass = $this->statusBadgeClass($status);
                $methodStr = (string) ($row['http_method'] ?? '');
                $methodClass = 'badge-method-' . strtolower($methodStr);

                echo '<tr>';
                echo '<td>' . $this->e($row['created_at'] ?? '') . '</td>';
                echo '<td><span class="badge ' . $this->e($methodClass) . '">' . $this->e($methodStr) . '</span></td>';
                echo '<td><code>' . $this->e($row['path'] ?? '') . '</code></td>';
                echo '<td><span class="badge ' . $statusClass . '">' . $this->e($status) . '</span></td>';
                echo '<td>' . $this->e($row['duration_ms'] ?? 0) . ' ms</td>';
                echo '<td>' . ($row['client_identifier'] !== null ? '<code>' . $this->e($row['client_identifier']) . '</code>' : '<span class="badge badge-muted">Pública</span>') . '</td>';
                echo '<td>' . $this->e($row['ip_address'] ?? '') . '</td>';
                echo '</tr>';
            }
            echo '</tbody></table>';
            echo '</div>';

            $this->renderPagination('/admin/logs', array_merge(['tab' => 'requests'], $f), $data['page'], $data['total_pages']);
        }

        echo '</section>';
    }

    /**
     * @param array{
     *     items: list<array<string, mixed>>,
     *     total: int,
     *     page: int,
     *     per_page: int,
     *     total_pages: int,
     *     filters: array{action: string, entity_type: string, username: string, date_from: string, date_to: string}
     * } $data
     */
    private function renderAuditTab(array $data): void
    {
        $f = $data['filters'];

        echo '<section class="card">';
        echo '<h2 class="card-title">Logs de Auditoria do Painel</h2>';
        echo '<p class="card-subtitle">Registro de ações administrativas com redaction automático de credenciais e tokens. Total: <strong>' . $this->e($data['total']) . '</strong> evento(s).</p>';

        echo '<form method="get" action="' . $this->e($this->url('/admin/logs')) . '" class="filter-bar">';
        echo '<input type="hidden" name="tab" value="audit">';

        echo '<div class="form-group">';
        echo '<label for="fa_action">Ação</label>';
        echo '<input type="text" id="fa_action" name="action" placeholder="Ex.: endpoint.created" value="' . $this->e($f['action']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="fa_entity">Entidade</label>';
        echo '<input type="text" id="fa_entity" name="entity_type" placeholder="Ex.: user, api_database" value="' . $this->e($f['entity_type']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="fa_user">Usuário</label>';
        echo '<input type="text" id="fa_user" name="username" placeholder="Login do usuário" value="' . $this->e($f['username']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="fa_from">Data inicial (UTC)</label>';
        echo '<input type="date" id="fa_from" name="date_from" value="' . $this->e($f['date_from']) . '">';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="fa_to">Data final (UTC)</label>';
        echo '<input type="date" id="fa_to" name="date_to" value="' . $this->e($f['date_to']) . '">';
        echo '</div>';

        echo '<div class="filter-actions">';
        echo '<button type="submit" class="btn btn-primary btn-sm">Filtrar</button>';
        echo '<a href="' . $this->e($this->url('/admin/logs?tab=audit')) . '" class="btn btn-secondary btn-sm">Limpar</a>';
        echo '</div>';
        echo '</form>';

        if ($data['items'] === []) {
            echo '<p class="empty-state">Nenhum evento de auditoria encontrado.</p>';
        } else {
            echo '<div class="table-wrapper">';
            echo '<table class="data-table">';
            echo '<thead><tr><th>Data (UTC)</th><th>Usuário</th><th>Ação</th><th>Entidade</th><th>Detalhes</th><th>IP</th></tr></thead>';
            echo '<tbody>';
            foreach ($data['items'] as $row) {
                $entity = (string) ($row['entity_type'] ?? '');
                if ($row['entity_id'] !== null && $row['entity_id'] !== '') {
                    $entity .= ' #' . (string) $row['entity_id'];
                }

                echo '<tr>';
                echo '<td>' . $this->e($row['created_at'] ?? '') . '</td>';
                echo '<td>' . $this->e($row['actor_name'] ?? 'sistema') . '</td>';
                echo '<td><code>' . $this->e($row['action'] ?? '') . '</code></td>';
                echo '<td>' . $this->e($entity) . '</td>';
                echo '<td class="details-cell">';
                if ($row['details_json'] !== null && $row['details_json'] !== '') {
                    echo '<code>' . $this->e($row['details_json']) . '</code>';
                } else {
                    echo '<span class="text-muted-sm">&mdash;</span>';
                }
                echo '</td>';
                echo '<td>' . $this->e($row['ip_address'] ?? '') . '</td>';
                echo '</tr>';
            }
            echo '</tbody></table>';
            echo '</div>';

            $this->renderPagination('/admin/logs', array_merge(['tab' => 'audit'], $f), $data['page'], $data['total_pages']);
        }

        echo '</section>';
    }

    /**
     * @param list<array{name: string, size_bytes: int, modified_at: string}> $files
     * @param ?array{
     *     allowed: bool,
     *     valid: bool,
     *     entries: list<array{timestamp: string, level: string, message: string, context_json: ?string}>,
     *     error: ?string
     * } $content
     */
    private function renderErrorsTab(array $files, ?string $selectedFile, ?array $content): void
    {
        echo '<section class="card">';
        echo '<h2 class="card-title">Logs de Erro e Sistema (<code>storage/logs/</code>)</h2>';
        echo '<p class="card-subtitle">Visualização restrita a administradores. Credenciais, tokens e chaves são automaticamente redatados pelo <code>Logger</code>.</p>';

        if ($files === []) {
            echo '<p class="empty-state">Nenhum arquivo de log encontrado em <code>storage/logs/</code> até o momento.</p>';
            echo '</section>';

            return;
        }

        echo '<form method="get" action="' . $this->e($this->url('/admin/logs')) . '" class="filter-bar">';
        echo '<input type="hidden" name="tab" value="errors">';
        echo '<div class="form-group">';
        echo '<label for="fe_file">Arquivo de Log</label>';
        echo '<select id="fe_file" name="file">';
        foreach ($files as $file) {
            $sel = $selectedFile === $file['name'] ? ' selected' : '';
            $kb = number_format($file['size_bytes'] / 1024, 1, ',', '.');
            echo '<option value="' . $this->e($file['name']) . '"' . $sel . '>'
                . $this->e($file['name'] . ' (' . $kb . ' KB — ' . $file['modified_at'] . ' UTC)')
                . '</option>';
        }
        echo '</select>';
        echo '</div>';
        echo '<div class="filter-actions">';
        echo '<button type="submit" class="btn btn-primary btn-sm">Carregar Arquivo</button>';
        echo '</div>';
        echo '</form>';

        if ($content !== null && !$content['valid']) {
            echo '<div class="alert alert-error"><span>' . $this->e($content['error'] ?? 'Arquivo inválido.') . '</span></div>';
        } elseif ($content !== null && $content['entries'] === []) {
            echo '<p class="empty-state">O arquivo selecionado não contém entradas registradas.</p>';
        } elseif ($content !== null) {
            echo '<div class="table-wrapper">';
            echo '<table class="data-table">';
            echo '<thead><tr><th>Timestamp</th><th>Nível</th><th>Mensagem</th><th>Contexto</th></tr></thead>';
            echo '<tbody>';
            foreach ($content['entries'] as $entry) {
                $levelClass = match ($entry['level']) {
                    'ERROR', 'CRITICAL' => 'badge-danger',
                    'WARNING' => 'badge-warning',
                    default => 'badge-muted',
                };
                echo '<tr>';
                echo '<td>' . $this->e($entry['timestamp']) . '</td>';
                echo '<td><span class="badge ' . $levelClass . '">' . $this->e($entry['level']) . '</span></td>';
                echo '<td>' . $this->e($entry['message']) . '</td>';
                echo '<td class="details-cell">';
                if ($entry['context_json'] !== null) {
                    echo '<code>' . $this->e($entry['context_json']) . '</code>';
                } else {
                    echo '<span class="text-muted-sm">&mdash;</span>';
                }
                echo '</td>';
                echo '</tr>';
            }
            echo '</tbody></table>';
            echo '</div>';
        }

        echo '</section>';
    }

    /**
     * @param array<string, string> $queryParams
     */
    private function renderPagination(string $basePath, array $queryParams, int $page, int $totalPages): void
    {
        if ($totalPages <= 1) {
            return;
        }

        $cleanParams = array_filter($queryParams, static fn (string $v): bool => $v !== '');

        echo '<div class="pagination-bar">';
        echo '<span class="text-muted-sm">Página ' . $this->e($page) . ' de ' . $this->e($totalPages) . '</span>';
        echo '<div class="actions-cell">';

        if ($page > 1) {
            $prevQuery = http_build_query(array_merge($cleanParams, ['page' => $page - 1]));
            echo '<a href="' . $this->e($this->url($basePath) . '?' . $prevQuery) . '" class="btn btn-secondary btn-xs">&laquo; Anterior</a>';
        }

        if ($page < $totalPages) {
            $nextQuery = http_build_query(array_merge($cleanParams, ['page' => $page + 1]));
            echo '<a href="' . $this->e($this->url($basePath) . '?' . $nextQuery) . '" class="btn btn-secondary btn-xs">Próxima &raquo;</a>';
        }

        echo '</div>';
        echo '</div>';
    }

    private function statusBadgeClass(int $status): string
    {
        if ($status >= 200 && $status < 300) {
            return 'badge-success';
        }
        if ($status >= 400 && $status < 500) {
            return 'badge-warning';
        }
        if ($status >= 500) {
            return 'badge-danger';
        }

        return 'badge-muted';
    }
}
