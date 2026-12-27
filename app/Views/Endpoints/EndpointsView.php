<?php

declare(strict_types=1);

namespace App\Views\Endpoints;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\ApiDatabase;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use App\Models\User;
use App\Services\EndpointService;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class EndpointsView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param list<ApiEndpoint> $endpoints
     * @param array<string, string> $flashes
     */
    public function renderIndex(User $currentUser, array $endpoints, array $flashes = []): string
    {
        $canWrite = $currentUser->role->canManageEndpoints();

        return $this->layout->renderPanel(
            title: 'Endpoints & Rotinas PHP',
            user: $currentUser,
            currentPath: '/admin/endpoints',
            contentRenderer: function () use ($endpoints, $canWrite): void {
                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Endpoints REST Dinâmicos</h2>';
                echo '<p class="card-subtitle">Todas as APIs criadas rodam sob o prefixo obrigatório <code>/api/...</code> com precedência de rotas estáticas sobre dinâmicas.</p>';
                echo '</div>';
                if ($canWrite) {
                    echo '<a href="' . $this->e($this->url('/admin/endpoints/create')) . '" class="btn btn-primary btn-sm">+ Novo Endpoint</a>';
                }
                echo '</div>';

                if ($endpoints === []) {
                    echo '<p class="empty-state">Nenhum endpoint cadastrado ainda.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>ID</th><th>Rota (/api/...)</th><th>Banco Padrão</th><th>Verbos</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($endpoints as $ep) {
                        $statusClass = $ep->isActive ? 'badge-success' : 'badge-danger';
                        $statusText = $ep->isActive ? 'Ativo' : 'Inativo';

                        echo '<tr>';
                        echo '<td>' . $this->e($ep->id) . '</td>';
                        echo '<td><code>' . $this->e($ep->path) . '</code>';
                        if ($ep->description !== null) {
                            echo '<br><span class="text-muted-sm">' . $this->e($ep->description) . '</span>';
                        }
                        echo '</td>';
                        echo '<td>' . ($ep->databaseName !== null ? $this->e($ep->databaseName) : '<span class="badge badge-muted">Nenhum</span>') . '</td>';
                        echo '<td><span class="badge badge-muted">' . $this->e($ep->methodCount) . ' verbo(s)</span></td>';
                        echo '<td><span class="badge ' . $statusClass . '">' . $statusText . '</span></td>';
                        echo '<td class="actions-cell">';

                        echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $ep->id)) . '" class="btn btn-primary btn-xs">' . ($canWrite ? 'Verbos &amp; Rotinas' : 'Visualizar') . '</a>';

                        if ($canWrite) {
                            echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $ep->id . '/edit')) . '" class="btn btn-secondary btn-xs">Editar</a>';

                            $toggleLabel = $ep->isActive ? 'Desativar' : 'Ativar';
                            echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $ep->id . '/toggle-status')) . '" class="inline-form">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-secondary btn-xs">' . $toggleLabel . '</button>';
                            echo '</form>';

                            echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $ep->id . '/delete')) . '" class="inline-form" data-confirm="Excluir este endpoint, todos os seus verbos HTTP e versões de rotinas?">';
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
     * @param list<ApiDatabase> $databases
     * @param array<string, mixed> $formData
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderEndpointForm(
        User $currentUser,
        ?ApiEndpoint $editingEndpoint,
        array $databases,
        array $formData = [],
        array $flashes = [],
        array $errors = [],
    ): string {
        $isEdit = $editingEndpoint !== null;
        $title = $isEdit ? 'Editar Endpoint' : 'Novo Endpoint';
        $action = $isEdit
            ? '/admin/endpoints/' . $editingEndpoint->id . '/edit'
            : '/admin/endpoints';

        $path = (string) ($formData['path'] ?? ($editingEndpoint?->path ?? '/api/v1/'));
        $description = (string) ($formData['description'] ?? ($editingEndpoint?->description ?? ''));
        $dbId = array_key_exists('api_database_id', $formData)
            ? $formData['api_database_id']
            : $editingEndpoint?->apiDatabaseId;
        $isActive = array_key_exists('is_active', $formData)
            ? (bool) $formData['is_active']
            : ($editingEndpoint?->isActive ?? true);

        return $this->layout->renderPanel(
            title: $title,
            user: $currentUser,
            currentPath: '/admin/endpoints',
            contentRenderer: function () use ($isEdit, $action, $path, $description, $dbId, $isActive, $databases): void {
                echo '<section class="card card-medium">';
                echo '<h2 class="card-title">' . ($isEdit ? 'Atualizar Endpoint' : 'Cadastrar Endpoint REST') . '</h2>';
                echo '<p class="card-subtitle">Informe o caminho sob <code>/api/...</code>. Use chaves para parâmetros dinâmicos, como <code>/api/v1/clients/{id}</code>.</p>';

                echo '<form method="post" action="' . $this->e($this->url($action)) . '" class="stack-form">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="ep_path">Caminho da Rota (obrigatório iniciar com /api/)</label>';
                echo '<input type="text" id="ep_path" name="path" required maxlength="255" placeholder="/api/v1/clients/{id}" value="' . $this->e($path) . '">';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="ep_description">Descrição (opcional)</label>';
                echo '<input type="text" id="ep_description" name="description" maxlength="500" placeholder="Ex.: Consulta e cadastro de clientes" value="' . $this->e($description) . '">';
                echo '</div>';

                echo '<div class="form-grid-2">';
                echo '<div class="form-group">';
                echo '<label for="ep_database">Banco de Dados Padrão (opcional)</label>';
                echo '<select id="ep_database" name="api_database_id">';
                echo '<option value="">Nenhum (rotina recebe $db = null)</option>';
                foreach ($databases as $db) {
                    $selected = ($dbId !== null && (int) $dbId === $db->id) ? ' selected' : '';
                    $suffix = $db->isActive ? '' : ' [Inativo]';
                    echo '<option value="' . $this->e($db->id) . '"' . $selected . '>' . $this->e($db->name . ' (' . $db->databaseName . ')' . $suffix) . '</option>';
                }
                echo '</select>';
                echo '</div>';

                echo '<div class="form-group">';
                echo '<label for="ep_is_active">Status</label>';
                echo '<select id="ep_is_active" name="is_active">';
                echo '<option value="1"' . ($isActive ? ' selected' : '') . '>Ativo</option>';
                echo '<option value="0"' . (!$isActive ? ' selected' : '') . '>Inativo</option>';
                echo '</select>';
                echo '</div>';
                echo '</div>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">' . ($isEdit ? 'Salvar Alterações' : 'Criar Endpoint') . '</button>';
                echo '<a href="' . $this->e($this->url('/admin/endpoints')) . '" class="btn btn-secondary">Cancelar</a>';
                echo '</div>';

                echo '</form>';
                echo '</section>';
            },
            flashes: $flashes,
            errors: $errors,
        );
    }

    /**
     * @param list<ApiEndpointMethod> $methods
     * @param list<ApiDatabase> $databases
     * @param array<string, mixed> $methodFormData
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderDetail(
        User $currentUser,
        ApiEndpoint $endpoint,
        array $methods,
        array $databases,
        ?ApiEndpointMethod $editingMethod = null,
        array $methodFormData = [],
        array $flashes = [],
        array $errors = [],
    ): string {
        $canWrite = $currentUser->role->canManageEndpoints();

        return $this->layout->renderPanel(
            title: 'Endpoint ' . $endpoint->path,
            user: $currentUser,
            currentPath: '/admin/endpoints',
            contentRenderer: function () use ($endpoint, $methods, $databases, $editingMethod, $methodFormData, $canWrite): void {
                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title"><code>' . $this->e($endpoint->path) . '</code></h2>';
                echo '<p class="card-subtitle">' . ($endpoint->description !== null ? $this->e($endpoint->description) : 'Sem descrição.')
                    . ' &bull; Banco padrão: <strong>' . ($endpoint->databaseName !== null ? $this->e($endpoint->databaseName) : 'Nenhum') . '</strong></p>';
                echo '</div>';
                echo '<div class="actions-cell">';
                if ($canWrite) {
                    echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/edit')) . '" class="btn btn-secondary btn-sm">Editar Endpoint</a>';
                }
                echo '<a href="' . $this->e($this->url('/admin/endpoints')) . '" class="btn btn-secondary btn-sm">Voltar</a>';
                echo '</div>';
                echo '</div>';

                echo '<h3 class="section-heading">Verbos HTTP Configurados</h3>';

                if ($methods === []) {
                    echo '<p class="empty-state">Nenhum verbo HTTP configurado para este endpoint ainda.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>Verbo</th><th>OAuth2 / Escopo</th><th>Banco</th><th>Rotina Ativa</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';

                    foreach ($methods as $m) {
                        $methodClass = 'badge-method-' . strtolower($m->httpMethod);
                        $statusClass = $m->isActive ? 'badge-success' : 'badge-danger';
                        $statusText = $m->isActive ? 'Ativo' : 'Inativo';
                        $dbLabel = $m->databaseName !== null
                            ? $m->databaseName . ' (sobrescrita)'
                            : ($endpoint->databaseName !== null ? $endpoint->databaseName . ' (herdado)' : 'Nenhum');

                        echo '<tr>';
                        echo '<td><span class="badge ' . $this->e($methodClass) . '">' . $this->e($m->httpMethod) . '</span></td>';
                        echo '<td>';
                        if ($m->requiresOAuth) {
                            echo '<span class="badge badge-role">OAuth2</span>';
                            if ($m->requiredScope !== null) {
                                echo ' <code>' . $this->e($m->requiredScope) . '</code>';
                            }
                        } else {
                            echo '<span class="badge badge-muted">Pública</span>';
                        }
                        echo '</td>';
                        echo '<td>' . $this->e($dbLabel) . '</td>';
                        echo '<td>';
                        if ($m->activeRoutineVersion !== null) {
                            $typeLabel = $m->routineType === 'uploaded_script' ? 'Upload' : 'Inline';
                            echo '<span class="badge badge-success">v' . $this->e($m->activeRoutineVersion) . ' (' . $typeLabel . ')</span>';
                        } else {
                            echo '<span class="badge badge-danger">Sem rotina</span>';
                        }
                        echo '</td>';
                        echo '<td><span class="badge ' . $statusClass . '">' . $statusText . '</span></td>';
                        echo '<td class="actions-cell">';

                        echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/methods/' . $m->id . '/routine')) . '" class="btn btn-primary btn-xs">'
                            . ($canWrite ? 'Rotina PHP' : 'Ver Rotina') . '</a>';

                        if ($canWrite) {
                            echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '?edit_method=' . $m->id)) . '" class="btn btn-secondary btn-xs">Editar Verbo</a>';

                            echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/methods/' . $m->id . '/delete')) . '" class="inline-form" data-confirm="Excluir este verbo HTTP e todas as suas versões de rotina?">';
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

                if ($canWrite) {
                    $isEditMethod = $editingMethod !== null;
                    $formAction = $isEditMethod
                        ? '/admin/endpoints/' . $endpoint->id . '/methods/' . $editingMethod->id . '/edit'
                        : '/admin/endpoints/' . $endpoint->id . '/methods';

                    $httpMethod = (string) ($methodFormData['http_method'] ?? ($editingMethod?->httpMethod ?? 'GET'));
                    $dbOverride = array_key_exists('api_database_id', $methodFormData)
                        ? $methodFormData['api_database_id']
                        : $editingMethod?->apiDatabaseId;
                    $requiresOAuth = array_key_exists('requires_oauth', $methodFormData)
                        ? (bool) $methodFormData['requires_oauth']
                        : ($editingMethod?->requiresOAuth ?? false);
                    $requiredScope = (string) ($methodFormData['required_scope'] ?? ($editingMethod?->requiredScope ?? ''));
                    $defaultHeaders = (string) ($methodFormData['default_headers_json'] ?? ($editingMethod?->defaultHeadersJson ?? ''));
                    $isActive = array_key_exists('is_active', $methodFormData)
                        ? (bool) $methodFormData['is_active']
                        : ($editingMethod?->isActive ?? true);

                    echo '<section class="card card-wide">';
                    echo '<h3 class="card-title">' . ($isEditMethod ? 'Editar Verbo ' . $this->e($editingMethod->httpMethod) : 'Adicionar Verbo HTTP') . '</h3>';

                    echo '<form method="post" action="' . $this->e($this->url($formAction)) . '" class="stack-form">';
                    $this->echoCsrfField();

                    echo '<div class="form-grid-2">';
                    echo '<div class="form-group">';
                    echo '<label for="m_http_method">Verbo HTTP</label>';
                    echo '<select id="m_http_method" name="http_method" required>';
                    foreach (ApiEndpointMethod::ALLOWED_HTTP_METHODS as $allowedVerb) {
                        $selected = $httpMethod === $allowedVerb ? ' selected' : '';
                        echo '<option value="' . $this->e($allowedVerb) . '"' . $selected . '>' . $this->e($allowedVerb) . '</option>';
                    }
                    echo '</select>';
                    echo '</div>';

                    echo '<div class="form-group">';
                    echo '<label for="m_database">Banco de Dados (sobrescrita opcional)</label>';
                    echo '<select id="m_database" name="api_database_id">';
                    echo '<option value="">Herdar padrão do endpoint</option>';
                    foreach ($databases as $db) {
                        $selected = ($dbOverride !== null && (int) $dbOverride === $db->id) ? ' selected' : '';
                        echo '<option value="' . $this->e($db->id) . '"' . $selected . '>' . $this->e($db->name . ' (' . $db->databaseName . ')') . '</option>';
                    }
                    echo '</select>';
                    echo '</div>';
                    echo '</div>';

                    echo '<div class="form-grid-2">';
                    echo '<div class="form-group">';
                    echo '<label for="m_required_scope">Escopo OAuth2 Exigido (opcional)</label>';
                    echo '<input type="text" id="m_required_scope" name="required_scope" maxlength="120" placeholder="Ex.: read ou write" value="' . $this->e($requiredScope) . '">';
                    echo '</div>';

                    echo '<div class="form-group">';
                    echo '<label for="m_is_active">Status do Verbo</label>';
                    echo '<select id="m_is_active" name="is_active">';
                    echo '<option value="1"' . ($isActive ? ' selected' : '') . '>Ativo</option>';
                    echo '<option value="0"' . (!$isActive ? ' selected' : '') . '>Inativo</option>';
                    echo '</select>';
                    echo '</div>';
                    echo '</div>';

                    echo '<label class="checkbox-group">';
                    echo '<input type="checkbox" name="requires_oauth" value="1"' . ($requiresOAuth ? ' checked' : '') . '>';
                    echo '<span>Exigir autenticação OAuth2 (<code>Authorization: Bearer &lt;token&gt;</code>) para este verbo</span>';
                    echo '</label>';

                    echo '<div class="form-group">';
                    echo '<label for="m_default_headers">Cabeçalhos Padrão em JSON (opcional)</label>';
                    echo '<input type="text" id="m_default_headers" name="default_headers_json" placeholder=\'{"X-API-Version":"1.0"}\' value="' . $this->e($defaultHeaders) . '">';
                    echo '</div>';

                    echo '<div class="form-actions">';
                    echo '<button type="submit" class="btn btn-primary">' . ($isEditMethod ? 'Salvar Verbo' : 'Adicionar Verbo HTTP') . '</button>';
                    if ($isEditMethod) {
                        echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id)) . '" class="btn btn-secondary">Cancelar Edição</a>';
                    }
                    echo '</div>';

                    echo '</form>';
                    echo '</section>';
                }
            },
            flashes: $flashes,
            errors: $errors,
        );
    }

    /**
     * @param list<ApiRoutine> $routines
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderRoutine(
        User $currentUser,
        ApiEndpoint $endpoint,
        ApiEndpointMethod $method,
        ?ApiRoutine $activeRoutine,
        array $routines,
        ?string $draftCode = null,
        array $flashes = [],
        array $errors = [],
    ): string {
        $canWrite = $currentUser->role->canManageEndpoints();
        $canUseTester = $currentUser->role->canUseApiTester();
        $editorValue = $draftCode
            ?? ($activeRoutine?->sourceCode ?? EndpointService::DEFAULT_ROUTINE_TEMPLATE);

        return $this->layout->renderPanel(
            title: 'Rotina PHP — ' . $method->httpMethod . ' ' . $endpoint->path,
            user: $currentUser,
            currentPath: '/admin/endpoints',
            contentRenderer: function () use ($endpoint, $method, $activeRoutine, $routines, $editorValue, $canWrite, $canUseTester): void {
                $methodClass = 'badge-method-' . strtolower($method->httpMethod);

                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title"><span class="badge ' . $this->e($methodClass) . '">' . $this->e($method->httpMethod) . '</span> <code>' . $this->e($endpoint->path) . '</code></h2>';
                echo '<p class="card-subtitle">Rotina executada em Closure estática isolada (sem acesso a <code>$this</code>). Saídas acidentais via <code>echo</code> são descartadas.</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id)) . '" class="btn btn-secondary btn-sm">Voltar ao Endpoint</a>';
                echo '</div>';

                echo '<div class="info-box">';
                echo '<h4>Cola Rápida — Variáveis Injetadas e Retorno Esperado</h4>';
                echo '<ul>';
                echo '<li><code>$request</code> (<code>App\Core\Request</code>): <code>$request->queryParam(\'q\')</code>, <code>$request->input(\'campo\')</code>, <code>$request->header(\'...\')</code>, <code>$request->clientIp</code></li>';
                echo '<li><code>$response</code> (<code>App\Core\Response</code>): <code>return $response->json($dados, 200);</code> ou <code>return $response->errorJson(\'codigo\', \'msg\', 400);</code></li>';
                echo '<li><code>$params</code> (<code>array&lt;string, string&gt;</code>): parâmetros dinâmicos da URL (ex.: <code>$params[\'id\']</code>)</li>';
                echo '<li><code>$db</code> (<code>?PDO</code>): conexão ao banco exclusivo da API (ou <code>null</code> se não houver vínculo)</li>';
                echo '<li><code>$auth</code> (<code>?array</code>): dados do cliente OAuth2 autenticado (<code>client_id</code>, <code>scopes</code>) ou <code>null</code> se pública</li>';
                echo '</ul>';
                echo '<p><strong>Retorno:</strong> retorne um <code>Response</code>, um <code>array</code> (serializado como JSON 200) ou <code>null</code> (204 No Content).</p>';
                echo '</div>';

                if (!$canWrite) {
                    echo '<h3 class="section-heading">Código da Rotina Ativa (Somente Leitura)</h3>';
                    if ($activeRoutine === null) {
                        echo '<p class="empty-state">Nenhuma rotina configurada para este verbo HTTP.</p>';
                    } else {
                        echo '<p>Versão ativa: <strong>v' . $this->e($activeRoutine->version) . '</strong></p>';
                        echo '<pre class="code-block">' . $this->e($activeRoutine->sourceCode ?? '// Código indisponível') . '</pre>';
                    }
                } else {
                    echo '<h3 class="section-heading">Modo 1 — Editor Inline de Código PHP</h3>';
                    echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/methods/' . $method->id . '/routine/inline')) . '" class="stack-form">';
                    $this->echoCsrfField();

                    echo '<div class="form-group">';
                    echo '<label for="routine_source_code">Código PHP (obrigatório iniciar com &lt;?php)</label>';
                    echo '<textarea id="routine_source_code" name="source_code" rows="14" class="code-editor" spellcheck="false" required>' . $this->e($editorValue) . '</textarea>';
                    echo '</div>';

                    echo '<div class="form-actions">';
                    echo '<button type="submit" class="btn btn-primary">Validar Sintaxe e Salvar Nova Versão</button>';
                    echo '</div>';
                    echo '</form>';

                    echo '<h3 class="section-heading">Modo 2 — Upload Seguro de Script .php</h3>';
                    echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/methods/' . $method->id . '/routine/upload')) . '" enctype="multipart/form-data" class="stack-form">';
                    $this->echoCsrfField();

                    echo '<div class="form-group">';
                    echo '<label for="routine_script_file">Selecionar arquivo .php (salvo fora de public_html/ em storage/scripts/)</label>';
                    echo '<input type="file" id="routine_script_file" name="script_file" accept=".php" required>';
                    echo '</div>';

                    echo '<div class="form-actions">';
                    echo '<button type="submit" class="btn btn-secondary">Validar e Enviar Script .php</button>';
                    echo '</div>';
                    echo '</form>';
                }

                echo '</section>';

                if ($canUseTester) {
                    $this->renderApiTesterCard($endpoint, $method);
                }

                echo '<section class="card">';
                echo '<h3 class="card-title">Histórico de Versões</h3>';
                if ($routines === []) {
                    echo '<p class="empty-state">Nenhuma versão salva até o momento.</p>';
                } else {
                    echo '<div class="table-wrapper">';
                    echo '<table class="data-table">';
                    echo '<thead><tr><th>Versão</th><th>Arquivo Gerenciado</th><th>Autor</th><th>Data (UTC)</th><th>Status</th><th>Ações</th></tr></thead>';
                    echo '<tbody>';
                    foreach ($routines as $r) {
                        $statusBadge = $r->isActive
                            ? '<span class="badge badge-success">Ativa</span>'
                            : '<span class="badge badge-muted">Histórico</span>';

                        echo '<tr>';
                        echo '<td><strong>v' . $this->e($r->version) . '</strong></td>';
                        echo '<td><code>' . $this->e($r->scriptPath ?? '—') . '</code></td>';
                        echo '<td>' . $this->e($r->createdByUsername ?? 'sistema') . '</td>';
                        echo '<td>' . $this->e($r->createdAt) . '</td>';
                        echo '<td>' . $statusBadge . '</td>';
                        echo '<td class="actions-cell">';
                        if ($canWrite && !$r->isActive) {
                            echo '<form method="post" action="' . $this->e($this->url('/admin/endpoints/' . $endpoint->id . '/methods/' . $method->id . '/routine/' . $r->id . '/activate')) . '" class="inline-form">';
                            $this->echoCsrfField();
                            echo '<button type="submit" class="btn btn-secondary btn-xs">Ativar v' . $this->e($r->version) . '</button>';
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
            errors: $errors,
        );
    }

    private function renderApiTesterCard(ApiEndpoint $endpoint, ApiEndpointMethod $method): void
    {
        $pathParams = [];
        if (preg_match_all('/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/', $endpoint->path, $matches) > 0) {
            $pathParams = array_values(array_unique($matches[1]));
        }

        $supportsBody = in_array($method->httpMethod, ['POST', 'PUT', 'PATCH', 'DELETE'], true);

        echo '<section class="card" id="api-tester" data-api-tester data-http-method="' . $this->e($method->httpMethod) . '" data-route-path="' . $this->e($endpoint->path) . '">';
        echo '<div class="card-header-row">';
        echo '<div>';
        echo '<h3 class="card-title">Testador Integrado (API Tester)</h3>';
        echo '<p class="card-subtitle">Dispara requisições reais diretamente do navegador via <code>fetch()</code> para a mesma origem (<code>' . $this->e($method->httpMethod . ' ' . $this->url($endpoint->path)) . '</code>).</p>';
        echo '</div>';
        echo '<span class="badge badge-muted">Client-side fetch()</span>';
        echo '</div>';

        echo '<div class="stack-form">';

        if ($pathParams !== []) {
            echo '<div class="form-grid-2">';
            foreach ($pathParams as $param) {
                $inputId = 'tester_param_' . $param;
                echo '<div class="form-group">';
                echo '<label for="' . $this->e($inputId) . '">Parâmetro de rota <code>{' . $this->e($param) . '}</code></label>';
                echo '<input type="text" id="' . $this->e($inputId) . '" data-tester-param="' . $this->e($param) . '" placeholder="Valor para ' . $this->e($param) . '" value="1">';
                echo '</div>';
            }
            echo '</div>';
        }

        echo '<div class="form-grid-2">';
        echo '<div class="form-group">';
        echo '<label for="tester_query">Query String (opcional, sem ?)</label>';
        echo '<input type="text" id="tester_query" data-tester-query placeholder="Ex.: page=1&amp;limit=10">';
        echo '</div>';

        echo '<div class="form-group">';
        $bearerLabel = $method->requiresOAuth
            ? 'Token Bearer OAuth2 (exigido por este verbo)'
            : 'Token Bearer OAuth2 (opcional)';
        echo '<label for="tester_bearer">' . $this->e($bearerLabel) . '</label>';
        echo '<input type="password" id="tester_bearer" data-tester-bearer autocomplete="off" placeholder="Cole o access_token retornado por /oauth/token">';
        echo '</div>';
        echo '</div>';

        echo '<div class="form-group">';
        echo '<label for="tester_headers">Cabeçalhos Extras em JSON (opcional)</label>';
        echo '<textarea id="tester_headers" data-tester-headers rows="2" class="code-editor" spellcheck="false" placeholder=\'{"X-Custom-Header": "valor"}\'></textarea>';
        echo '</div>';

        if ($supportsBody) {
            echo '<div class="form-group">';
            echo '<label for="tester_body">Corpo JSON da Requisição</label>';
            echo '<textarea id="tester_body" data-tester-body rows="5" class="code-editor" spellcheck="false">{"exemplo": "valor"}</textarea>';
            echo '</div>';
        }

        echo '<div class="form-actions">';
        echo '<button type="button" class="btn btn-primary" data-tester-submit>Executar ' . $this->e($method->httpMethod) . '</button>';
        echo '<span class="text-muted-sm" data-tester-url-preview>URL: ' . $this->e($this->url($endpoint->path)) . '</span>';
        echo '</div>';

        echo '<div class="api-tester-result is-hidden" data-tester-result>';
        echo '<div class="api-tester-meta">';
        echo '<span class="badge badge-muted" data-tester-status>Status: —</span>';
        echo '<span class="badge badge-muted" data-tester-duration>0 ms</span>';
        echo '<code data-tester-resolved-url></code>';
        echo '</div>';
        echo '<h4 class="section-heading">Cabeçalhos da Resposta</h4>';
        echo '<pre class="code-block" data-tester-res-headers></pre>';
        echo '<h4 class="section-heading">Corpo da Resposta</h4>';
        echo '<pre class="code-block" data-tester-res-body></pre>';
        echo '</div>';

        echo '</div>';
        echo '</section>';
    }
}
