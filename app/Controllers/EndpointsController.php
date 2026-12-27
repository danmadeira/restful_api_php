<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\DatabaseConnectionService;
use App\Services\EndpointService;
use App\Views\Endpoints\EndpointsView;

final readonly class EndpointsController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private EndpointService $endpointService,
        private DatabaseConnectionService $databaseService,
        private EndpointsView $endpointsView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->endpointsView->renderIndex(
            currentUser: $actor,
            endpoints: $this->endpointService->listEndpoints(),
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

        $html = $this->endpointsView->renderEndpointForm(
            currentUser: $actor,
            editingEndpoint: null,
            databases: $this->databaseService->listAll(),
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

        $path = is_string($request->input('path')) ? $request->input('path') : '';
        $description = is_string($request->input('description')) ? $request->input('description') : '';
        $dbId = $this->parseOptionalInt($request->input('api_database_id'));
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->endpointService->createEndpoint(
            actor: $actor,
            rawPath: $path,
            description: $description,
            apiDatabaseId: $dbId,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success'] && $result['endpointId'] !== null) {
            $this->session->flash('success', 'Endpoint criado com sucesso. Agora adicione os verbos HTTP e rotinas.');

            return Response::redirect('/admin/endpoints/' . $result['endpointId'], 302);
        }

        $html = $this->endpointsView->renderEndpointForm(
            currentUser: $actor,
            editingEndpoint: null,
            databases: $this->databaseService->listAll(),
            formData: [
                'path' => $path,
                'description' => $description,
                'api_database_id' => $dbId,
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
    public function show(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        if ($endpoint === null) {
            $this->session->flash('error', 'Endpoint não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $editingMethod = null;
        if ($actor->role->canManageEndpoints()) {
            $editMethodId = $this->parseOptionalInt($request->queryParam('edit_method'));
            if ($editMethodId !== null) {
                $candidate = $this->endpointService->findMethodById($editMethodId);
                if ($candidate !== null && $candidate->endpointId === $endpoint->id) {
                    $editingMethod = $candidate;
                }
            }
        }

        $databases = $actor->role->canManageEndpoints() ? $this->databaseService->listAll() : [];

        $html = $this->endpointsView->renderDetail(
            currentUser: $actor,
            endpoint: $endpoint,
            methods: $this->endpointService->listMethods($endpoint->id),
            databases: $databases,
            editingMethod: $editingMethod,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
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

        $id = $this->parseId($params, 'id');
        $endpoint = $id !== null ? $this->endpointService->findEndpointById($id) : null;
        if ($endpoint === null) {
            $this->session->flash('error', 'Endpoint não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $html = $this->endpointsView->renderEndpointForm(
            currentUser: $actor,
            editingEndpoint: $endpoint,
            databases: $this->databaseService->listAll(),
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

        $id = $this->parseId($params, 'id');
        $endpoint = $id !== null ? $this->endpointService->findEndpointById($id) : null;
        if ($endpoint === null) {
            $this->session->flash('error', 'Endpoint não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $path = is_string($request->input('path')) ? $request->input('path') : '';
        $description = is_string($request->input('description')) ? $request->input('description') : '';
        $dbId = $this->parseOptionalInt($request->input('api_database_id'));
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->endpointService->updateEndpoint(
            actor: $actor,
            id: $endpoint->id,
            rawPath: $path,
            description: $description,
            apiDatabaseId: $dbId,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Endpoint atualizado com sucesso.');

            return Response::redirect('/admin/endpoints/' . $endpoint->id, 302);
        }

        $html = $this->endpointsView->renderEndpointForm(
            currentUser: $actor,
            editingEndpoint: $endpoint,
            databases: $this->databaseService->listAll(),
            formData: [
                'path' => $path,
                'description' => $description,
                'api_database_id' => $dbId,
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
    public function toggleStatus(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params, 'id');
        if ($id === null) {
            $this->session->flash('error', 'Endpoint inválido.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $result = $this->endpointService->toggleEndpointStatus($actor, $id, $request->clientIp);
        if ($result['success']) {
            $label = $result['newStatus'] === true ? 'ativado' : 'desativado';
            $this->session->flash('success', sprintf('Endpoint %s com sucesso.', $label));
        } else {
            $this->session->flash('error', $result['error'] ?? 'Falha ao alterar status.');
        }

        return Response::redirect('/admin/endpoints', 302);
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

        $id = $this->parseId($params, 'id');
        if ($id === null) {
            $this->session->flash('error', 'Endpoint inválido.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $result = $this->endpointService->deleteEndpoint($actor, $id, $request->clientIp);
        $this->session->flash(
            $result['success'] ? 'success' : 'error',
            $result['success'] ? 'Endpoint excluído com sucesso.' : ($result['error'] ?? 'Falha ao excluir endpoint.')
        );

        return Response::redirect('/admin/endpoints', 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function storeMethod(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        if ($endpoint === null) {
            $this->session->flash('error', 'Endpoint não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $httpMethod = is_string($request->input('http_method')) ? $request->input('http_method') : 'GET';
        $dbOverride = $this->parseOptionalInt($request->input('api_database_id'));
        $requiresOAuth = (string) $request->input('requires_oauth', '0') === '1';
        $requiredScope = is_string($request->input('required_scope')) ? $request->input('required_scope') : '';
        $defaultHeaders = is_string($request->input('default_headers_json')) ? $request->input('default_headers_json') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->endpointService->createMethod(
            actor: $actor,
            endpointId: $endpoint->id,
            httpMethod: $httpMethod,
            apiDatabaseId: $dbOverride,
            requiresOAuth: $requiresOAuth,
            requiredScope: $requiredScope,
            defaultHeadersRaw: $defaultHeaders,
            routineType: 'inline_code',
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success'] && $result['methodId'] !== null) {
            $this->session->flash('success', 'Verbo HTTP adicionado. Agora defina a rotina PHP.');

            return Response::redirect('/admin/endpoints/' . $endpoint->id . '/methods/' . $result['methodId'] . '/routine', 302);
        }

        $html = $this->endpointsView->renderDetail(
            currentUser: $actor,
            endpoint: $endpoint,
            methods: $this->endpointService->listMethods($endpoint->id),
            databases: $this->databaseService->listAll(),
            editingMethod: null,
            methodFormData: [
                'http_method' => $httpMethod,
                'api_database_id' => $dbOverride,
                'requires_oauth' => $requiresOAuth,
                'required_scope' => $requiredScope,
                'default_headers_json' => $defaultHeaders,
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
    public function updateMethod(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        $method = $methodId !== null ? $this->endpointService->findMethodById($methodId) : null;

        if ($endpoint === null || $method === null || $method->endpointId !== $endpoint->id) {
            $this->session->flash('error', 'Endpoint ou verbo HTTP não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $httpMethod = is_string($request->input('http_method')) ? $request->input('http_method') : $method->httpMethod;
        $dbOverride = $this->parseOptionalInt($request->input('api_database_id'));
        $requiresOAuth = (string) $request->input('requires_oauth', '0') === '1';
        $requiredScope = is_string($request->input('required_scope')) ? $request->input('required_scope') : '';
        $defaultHeaders = is_string($request->input('default_headers_json')) ? $request->input('default_headers_json') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->endpointService->updateMethod(
            actor: $actor,
            endpointId: $endpoint->id,
            methodId: $method->id,
            httpMethod: $httpMethod,
            apiDatabaseId: $dbOverride,
            requiresOAuth: $requiresOAuth,
            requiredScope: $requiredScope,
            defaultHeadersRaw: $defaultHeaders,
            routineType: $method->routineType,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Verbo HTTP atualizado com sucesso.');

            return Response::redirect('/admin/endpoints/' . $endpoint->id, 302);
        }

        $html = $this->endpointsView->renderDetail(
            currentUser: $actor,
            endpoint: $endpoint,
            methods: $this->endpointService->listMethods($endpoint->id),
            databases: $this->databaseService->listAll(),
            editingMethod: $method,
            methodFormData: [
                'http_method' => $httpMethod,
                'api_database_id' => $dbOverride,
                'requires_oauth' => $requiresOAuth,
                'required_scope' => $requiredScope,
                'default_headers_json' => $defaultHeaders,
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
    public function deleteMethod(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        if ($endpointId === null || $methodId === null) {
            $this->session->flash('error', 'Parâmetros inválidos.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $result = $this->endpointService->deleteMethod($actor, $endpointId, $methodId, $request->clientIp);
        $this->session->flash(
            $result['success'] ? 'success' : 'error',
            $result['success'] ? 'Verbo HTTP excluído com sucesso.' : ($result['error'] ?? 'Falha ao excluir verbo HTTP.')
        );

        return Response::redirect('/admin/endpoints/' . $endpointId, 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function showRoutine(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        $method = $methodId !== null ? $this->endpointService->findMethodById($methodId) : null;

        if ($endpoint === null || $method === null || $method->endpointId !== $endpoint->id) {
            $this->session->flash('error', 'Endpoint ou verbo HTTP não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $html = $this->endpointsView->renderRoutine(
            currentUser: $actor,
            endpoint: $endpoint,
            method: $method,
            activeRoutine: $this->endpointService->findActiveRoutine($method->id),
            routines: $this->endpointService->listRoutines($method->id),
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    /**
     * @param array<string, string> $params
     */
    public function saveInlineRoutine(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        $method = $methodId !== null ? $this->endpointService->findMethodById($methodId) : null;

        if ($endpoint === null || $method === null || $method->endpointId !== $endpoint->id) {
            $this->session->flash('error', 'Endpoint ou verbo HTTP não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $sourceCode = is_string($request->input('source_code')) ? $request->input('source_code') : '';
        $result = $this->endpointService->saveInlineRoutine(
            actor: $actor,
            endpointId: $endpoint->id,
            methodId: $method->id,
            sourceCode: $sourceCode,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', sprintf('Rotina PHP inline salva e ativada (v%d).', (int) $result['version']));

            return Response::redirect('/admin/endpoints/' . $endpoint->id . '/methods/' . $method->id . '/routine', 302);
        }

        $html = $this->endpointsView->renderRoutine(
            currentUser: $actor,
            endpoint: $endpoint,
            method: $method,
            activeRoutine: $this->endpointService->findActiveRoutine($method->id),
            routines: $this->endpointService->listRoutines($method->id),
            draftCode: $sourceCode,
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
        );

        return Response::html($html, 422);
    }

    /**
     * @param array<string, string> $params
     */
    public function uploadRoutine(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        $endpoint = $endpointId !== null ? $this->endpointService->findEndpointById($endpointId) : null;
        $method = $methodId !== null ? $this->endpointService->findMethodById($methodId) : null;

        if ($endpoint === null || $method === null || $method->endpointId !== $endpoint->id) {
            $this->session->flash('error', 'Endpoint ou verbo HTTP não encontrado.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $fileEntry = is_array($request->files['script_file'] ?? null) ? $request->files['script_file'] : [];
        $result = $this->endpointService->saveUploadedRoutine(
            actor: $actor,
            endpointId: $endpoint->id,
            methodId: $method->id,
            fileEntry: $fileEntry,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', sprintf('Script PHP enviado, validado e ativado (v%d).', (int) $result['version']));

            return Response::redirect('/admin/endpoints/' . $endpoint->id . '/methods/' . $method->id . '/routine', 302);
        }

        $html = $this->endpointsView->renderRoutine(
            currentUser: $actor,
            endpoint: $endpoint,
            method: $method,
            activeRoutine: $this->endpointService->findActiveRoutine($method->id),
            routines: $this->endpointService->listRoutines($method->id),
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
        );

        return Response::html($html, 422);
    }

    /**
     * @param array<string, string> $params
     */
    public function activateRoutine(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $endpointId = $this->parseId($params, 'id');
        $methodId = $this->parseId($params, 'methodId');
        $routineId = $this->parseId($params, 'routineId');

        if ($endpointId === null || $methodId === null || $routineId === null) {
            $this->session->flash('error', 'Parâmetros inválidos.');

            return Response::redirect('/admin/endpoints', 302);
        }

        $result = $this->endpointService->activateRoutineVersion(
            actor: $actor,
            endpointId: $endpointId,
            methodId: $methodId,
            routineId: $routineId,
            clientIp: $request->clientIp,
        );

        $this->session->flash(
            $result['success'] ? 'success' : 'error',
            $result['success'] ? 'Versão de rotina ativada com sucesso.' : ($result['error'] ?? 'Falha ao ativar versão.')
        );

        return Response::redirect('/admin/endpoints/' . $endpointId . '/methods/' . $methodId . '/routine', 302);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }

    /**
     * @param array<string, string> $params
     */
    private function parseId(array $params, string $key): ?int
    {
        $raw = $params[$key] ?? '';
        if ($raw === '' || !ctype_digit($raw)) {
            return null;
        }

        $id = (int) $raw;

        return $id > 0 ? $id : null;
    }

    private function parseOptionalInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value > 0 ? $value : null;
        }

        if (!is_string($value)) {
            return null;
        }

        $trimmed = trim($value);
        if ($trimmed === '' || !ctype_digit($trimmed)) {
            return null;
        }

        $id = (int) $trimmed;

        return $id > 0 ? $id : null;
    }
}
