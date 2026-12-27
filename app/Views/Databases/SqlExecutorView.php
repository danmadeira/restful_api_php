<?php

declare(strict_types=1);

namespace App\Views\Databases;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\ApiDatabase;
use App\Models\User;
use App\Services\SqlExecutorService;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class SqlExecutorView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param ?array{
     *     success: bool,
     *     error: ?string,
     *     columns: list<string>,
     *     rows: list<list<mixed>>,
     *     truncated: bool,
     *     max_rows: int,
     *     row_count: int,
     *     affected_rows: int,
     *     duration_ms: int,
     *     command_type: string
     * } $executionResult
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function render(
        User $currentUser,
        ApiDatabase $database,
        string $sqlQuery,
        ?array $executionResult = null,
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->layout->renderPanel(
            title: 'Mini Executor SQL — ' . $database->name,
            user: $currentUser,
            currentPath: '/admin/databases',
            contentRenderer: function () use ($database, $sqlQuery, $executionResult): void {
                echo '<section class="card">';
                echo '<div class="card-header-row">';
                echo '<div>';
                echo '<h2 class="card-title">Mini Executor SQL</h2>';
                echo '<p class="card-subtitle">Alvo: <strong>' . $this->e($database->name) . '</strong> (<code>' . $this->e($database->host . ':' . $database->port . '/' . $database->databaseName) . '</code>)</p>';
                echo '</div>';
                echo '<a href="' . $this->e($this->url('/admin/databases')) . '" class="btn btn-secondary btn-sm">Voltar aos Bancos</a>';
                echo '</div>';

                echo '<div class="info-box">';
                echo '<h4>Regras de Segurança do Mini Executor SQL</h4>';
                echo '<ul>';
                echo '<li>Restrito exclusivamente ao perfil <strong>Administrador</strong> e isolado apenas para bancos cadastrados em <code>api_databases</code> (nunca opera sobre o banco principal do Builder).</li>';
                echo '<li>Executa uma única instrução SQL por envio. Comandos <code>USE</code> e referências ao banco principal são bloqueados.</li>';
                echo '<li>Consultas <code>SELECT</code> exibem no máximo <strong>' . $this->e(SqlExecutorService::DEFAULT_MAX_RESULT_ROWS) . ' linhas</strong> por execução. Todas as execuções são gravadas em <code>audit_logs</code>.</li>';
                echo '</ul>';
                echo '</div>';

                echo '<form method="post" action="' . $this->e($this->url('/admin/databases/' . $database->id . '/sql')) . '" class="stack-form" data-confirm="Confirmar a execução desta instrução SQL no banco ' . $this->e($database->databaseName) . '?">';
                $this->echoCsrfField();

                echo '<div class="form-group">';
                echo '<label for="sql_query">Instrução SQL (consulta única)</label>';
                echo '<textarea id="sql_query" name="sql_query" rows="8" class="code-editor" spellcheck="false" required>' . $this->e($sqlQuery) . '</textarea>';
                echo '</div>';

                echo '<label class="checkbox-group">';
                echo '<input type="checkbox" name="confirm_execution" value="1" required>';
                echo '<span>Confirmo que revisei esta instrução SQL e autorizo sua execução no banco exclusivo <code>' . $this->e($database->databaseName) . '</code> (ação auditada).</span>';
                echo '</label>';

                echo '<div class="form-actions">';
                echo '<button type="submit" class="btn btn-primary">Executar SQL</button>';
                echo '</div>';
                echo '</form>';
                echo '</section>';

                if ($executionResult !== null && $executionResult['success']) {
                    echo '<section class="card">';
                    echo '<div class="card-header-row">';
                    echo '<h3 class="card-title">Resultado da Execução</h3>';
                    echo '<div class="actions-cell">';
                    echo '<span class="badge badge-success">' . $this->e($executionResult['command_type']) . '</span>';
                    echo '<span class="badge badge-muted">' . $this->e($executionResult['duration_ms']) . ' ms</span>';
                    if ($executionResult['columns'] !== []) {
                        echo '<span class="badge badge-muted">' . $this->e($executionResult['row_count']) . ' linha(s) exibida(s)</span>';
                    } else {
                        echo '<span class="badge badge-muted">' . $this->e($executionResult['affected_rows']) . ' linha(s) afetada(s)</span>';
                    }
                    echo '</div>';
                    echo '</div>';

                    if ($executionResult['truncated']) {
                        echo '<div class="alert alert-warning"><span>Resultado truncado ao limite de ' . $this->e($executionResult['max_rows']) . ' linhas. Utilize <code>LIMIT</code> na consulta para refinar os dados.</span></div>';
                    }

                    if ($executionResult['columns'] === []) {
                        echo '<p class="empty-state">Instrução executada com sucesso. Linhas afetadas: <strong>' . $this->e($executionResult['affected_rows']) . '</strong>.</p>';
                    } elseif ($executionResult['rows'] === []) {
                        echo '<p class="empty-state">Consulta executada com sucesso, sem registros retornados.</p>';
                    } else {
                        echo '<div class="table-wrapper">';
                        echo '<table class="data-table">';
                        echo '<thead><tr>';
                        foreach ($executionResult['columns'] as $col) {
                            echo '<th>' . $this->e($col) . '</th>';
                        }
                        echo '</tr></thead>';
                        echo '<tbody>';
                        foreach ($executionResult['rows'] as $row) {
                            echo '<tr>';
                            foreach ($executionResult['columns'] as $colIndex => $col) {
                                $val = $row[$colIndex] ?? null;
                                if ($val === null) {
                                    echo '<td><span class="badge badge-muted">NULL</span></td>';
                                } else {
                                    echo '<td><code>' . $this->e(is_scalar($val) ? (string) $val : json_encode($val)) . '</code></td>';
                                }
                            }
                            echo '</tr>';
                        }
                        echo '</tbody></table>';
                        echo '</div>';
                    }

                    echo '</section>';
                }
            },
            flashes: $flashes,
            errors: $errors,
        );
    }
}
