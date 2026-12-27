<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Services\SqlExecutorService;
use App\Views\Databases\SqlExecutorView;

final readonly class SqlExecutorController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private DatabaseConnectionService $databaseService,
        private SqlExecutorService $sqlExecutorService,
        private SqlExecutorView $sqlExecutorView,
        private Session $session,
    ) {
    }

    /**
     * @param array<string, string> $params
     */
    public function show(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $dbId = (int) ($params['id'] ?? 0);
        $db = $this->databaseService->findById($dbId);
        if ($db === null) {
            $this->session->flash('error', 'Conexão de banco de dados não encontrada.');

            return Response::redirect('/admin/databases', 302);
        }

        $html = $this->sqlExecutorView->render(
            currentUser: $actor,
            database: $db,
            sqlQuery: 'SHOW TABLES;',
            executionResult: null,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    /**
     * @param array<string, string> $params
     */
    public function execute(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $dbId = (int) ($params['id'] ?? 0);
        $db = $this->databaseService->findById($dbId);
        if ($db === null) {
            $this->session->flash('error', 'Conexão de banco de dados não encontrada.');

            return Response::redirect('/admin/databases', 302);
        }

        $sql = is_string($request->input('sql_query')) ? $request->input('sql_query') : '';
        $confirmed = (string) $request->input('confirm_execution', '0') === '1';

        $result = $this->sqlExecutorService->execute(
            actor: $actor,
            databaseId: $db->id,
            sql: $sql,
            confirmed: $confirmed,
            clientIp: $request->clientIp,
        );

        $errors = !$result['success'] && $result['error'] !== null ? [$result['error']] : [];

        $html = $this->sqlExecutorView->render(
            currentUser: $actor,
            database: $db,
            sqlQuery: $sql,
            executionResult: $result,
            flashes: $this->session->pullAllFlashes(),
            errors: $errors,
        );

        return Response::html($html, $result['success'] ? 200 : 422);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }
}
