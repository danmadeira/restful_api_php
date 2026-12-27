<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Views\Databases\DatabasesView;

final readonly class DatabasesController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private DatabaseConnectionService $databaseService,
        private DatabasesView $databasesView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->databasesView->renderIndex(
            currentUser: $actor,
            databases: $this->databaseService->listAll(),
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function create(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->databasesView->renderForm(
            currentUser: $actor,
            editingDb: null,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function store(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $name = is_string($request->input('name')) ? $request->input('name') : '';
        $host = is_string($request->input('host')) ? $request->input('host') : '';
        $port = $this->parsePort($request->input('port', '3306'));
        $databaseName = is_string($request->input('database_name')) ? $request->input('database_name') : '';
        $username = is_string($request->input('username')) ? $request->input('username') : '';
        $password = is_string($request->input('password')) ? $request->input('password') : '';
        $charset = is_string($request->input('charset')) ? $request->input('charset') : 'utf8mb4';
        $isActive = (string) $request->input('is_active', '1') === '1';
        $attemptAutoCreate = (string) $request->input('attempt_auto_create', '0') === '1';

        $result = $this->databaseService->createDatabase(
            actor: $actor,
            name: $name,
            host: $host,
            port: $port,
            databaseName: $databaseName,
            username: $username,
            plainPassword: $password,
            charset: $charset,
            isActive: $isActive,
            attemptAutoCreate: $attemptAutoCreate,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $message = $result['createdOnServer']
                ? 'Banco criado/verificado no servidor e conexão salva com sucesso.'
                : 'Conexão de banco de dados cadastrada com sucesso.';
            $this->session->flash('success', $message);

            return Response::redirect('/admin/databases', 302);
        }

        $html = $this->databasesView->renderForm(
            currentUser: $actor,
            editingDb: null,
            formData: [
                'name' => $name,
                'host' => $host,
                'port' => $port,
                'database_name' => $databaseName,
                'username' => $username,
                'charset' => $charset,
                'is_active' => $isActive,
                'attempt_auto_create' => !$result['fallbackRequired'] && $attemptAutoCreate,
            ],
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
            fallbackRequired: $result['fallbackRequired'],
            fallbackSql: $result['fallbackSql'],
        );

        return Response::html($html, 422);
    }

    /**
     * @param array<string, string> $params
     */
    public function edit(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        $db = $id !== null ? $this->databaseService->findById($id) : null;
        if ($db === null) {
            $this->session->flash('error', 'Conexão de banco de dados não encontrada.');

            return Response::redirect('/admin/databases', 302);
        }

        $html = $this->databasesView->renderForm(
            currentUser: $actor,
            editingDb: $db,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    /**
     * @param array<string, string> $params
     */
    public function update(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        $db = $id !== null ? $this->databaseService->findById($id) : null;
        if ($db === null) {
            $this->session->flash('error', 'Conexão de banco de dados não encontrada.');

            return Response::redirect('/admin/databases', 302);
        }

        $name = is_string($request->input('name')) ? $request->input('name') : '';
        $host = is_string($request->input('host')) ? $request->input('host') : '';
        $port = $this->parsePort($request->input('port', '3306'));
        $databaseName = is_string($request->input('database_name')) ? $request->input('database_name') : '';
        $username = is_string($request->input('username')) ? $request->input('username') : '';
        $password = is_string($request->input('password')) ? $request->input('password') : '';
        $clearPassword = (string) $request->input('clear_password', '0') === '1';
        $charset = is_string($request->input('charset')) ? $request->input('charset') : 'utf8mb4';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->databaseService->updateDatabase(
            actor: $actor,
            id: $db->id,
            name: $name,
            host: $host,
            port: $port,
            databaseName: $databaseName,
            username: $username,
            newPlainPassword: $password,
            clearPassword: $clearPassword,
            charset: $charset,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Conexão de banco de dados atualizada com sucesso.');

            return Response::redirect('/admin/databases', 302);
        }

        $html = $this->databasesView->renderForm(
            currentUser: $actor,
            editingDb: $db,
            formData: [
                'name' => $name,
                'host' => $host,
                'port' => $port,
                'database_name' => $databaseName,
                'username' => $username,
                'charset' => $charset,
                'is_active' => $isActive,
            ],
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
        );

        return Response::html($html, 422);
    }

    /**
     * @param array<string, string> $params
     */
    public function test(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        if ($id === null) {
            $this->session->flash('error', 'Conexão inválida.');

            return Response::redirect('/admin/databases', 302);
        }

        $result = $this->databaseService->testSavedConnection($actor, $id, $request->clientIp);
        $this->session->flash($result['success'] ? 'success' : 'error', $result['message']);

        return Response::redirect('/admin/databases', 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function toggleStatus(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        if ($id === null) {
            $this->session->flash('error', 'Conexão inválida.');

            return Response::redirect('/admin/databases', 302);
        }

        $result = $this->databaseService->toggleStatus($actor, $id, $request->clientIp);
        if ($result['success']) {
            $statusLabel = $result['newStatus'] === true ? 'ativada' : 'desativada';
            $this->session->flash('success', sprintf('Conexão %s com sucesso.', $statusLabel));
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível alterar o status da conexão.');
        }

        return Response::redirect('/admin/databases', 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function delete(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        if ($id === null) {
            $this->session->flash('error', 'Conexão inválida.');

            return Response::redirect('/admin/databases', 302);
        }

        $result = $this->databaseService->deleteDatabase($actor, $id, $request->clientIp);
        if ($result['success']) {
            $this->session->flash('success', 'Conexão de banco de dados excluída com sucesso.');
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível excluir a conexão.');
        }

        return Response::redirect('/admin/databases', 302);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }

    /**
     * @param array<string, string> $params
     */
    private function parseId(array $params): ?int
    {
        $raw = $params['id'] ?? '';
        if ($raw === '' || !ctype_digit($raw)) {
            return null;
        }

        $id = (int) $raw;

        return $id > 0 ? $id : null;
    }

    private function parsePort(mixed $rawPort): int
    {
        if (is_int($rawPort)) {
            return $rawPort;
        }

        if (!is_string($rawPort)) {
            return 0;
        }

        $trimmed = trim($rawPort);
        $filtered = filter_var($trimmed, FILTER_VALIDATE_INT);

        return is_int($filtered) ? $filtered : 0;
    }
}
