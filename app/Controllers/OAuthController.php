<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\OAuth2Service;
use App\Views\OAuth\OAuthView;

final readonly class OAuthController
{
    private const string ONE_TIME_SECRET_KEY = '_oauth_one_time_secret';

    public function __construct(
        private AuthProviderInterface $authProvider,
        private OAuth2Service $oauthService,
        private OAuthView $oauthView,
        private Session $session,
    ) {
    }

    public function token(Request $request): Response
    {
        return $this->oauthService->issueClientCredentialsToken($request);
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $oneTimeSecret = $this->pullOneTimeSecret();

        $html = $this->oauthView->renderIndex(
            currentUser: $actor,
            clients: $this->oauthService->listClients(),
            recentTokens: $this->oauthService->listRecentTokens(50),
            oneTimeSecret: $oneTimeSecret,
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

        $html = $this->oauthView->renderForm(
            currentUser: $actor,
            editingClient: null,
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
        $scopes = is_string($request->input('scopes')) ? $request->input('scopes') : '';
        $grantTypes = is_string($request->input('grant_types')) ? $request->input('grant_types') : 'client_credentials';
        $redirectUri = is_string($request->input('redirect_uri')) ? $request->input('redirect_uri') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->oauthService->createClient(
            actor: $actor,
            name: $name,
            rawScopes: $scopes,
            rawGrantTypes: $grantTypes,
            redirectUri: $redirectUri,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success'] && $result['clientId'] !== null && $result['plainSecret'] !== null) {
            $this->session->set(self::ONE_TIME_SECRET_KEY, [
                'name' => trim($name),
                'client_id' => $result['clientId'],
                'client_secret' => $result['plainSecret'],
            ]);
            $this->session->flash('success', 'Conta OAuth2 criada com sucesso. Copie o Client Secret exibido abaixo.');

            return Response::redirect('/admin/oauth', 302);
        }

        $html = $this->oauthView->renderForm(
            currentUser: $actor,
            editingClient: null,
            formData: [
                'name' => $name,
                'scopes' => $scopes,
                'grant_types' => $grantTypes,
                'redirect_uri' => $redirectUri,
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
    public function edit(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        $client = $id !== null ? $this->oauthService->findClientById($id) : null;
        if ($client === null) {
            $this->session->flash('error', 'Conta OAuth2 não encontrada.');

            return Response::redirect('/admin/oauth', 302);
        }

        $html = $this->oauthView->renderForm(
            currentUser: $actor,
            editingClient: $client,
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
        $client = $id !== null ? $this->oauthService->findClientById($id) : null;
        if ($client === null) {
            $this->session->flash('error', 'Conta OAuth2 não encontrada.');

            return Response::redirect('/admin/oauth', 302);
        }

        $name = is_string($request->input('name')) ? $request->input('name') : '';
        $scopes = is_string($request->input('scopes')) ? $request->input('scopes') : '';
        $grantTypes = is_string($request->input('grant_types')) ? $request->input('grant_types') : 'client_credentials';
        $redirectUri = is_string($request->input('redirect_uri')) ? $request->input('redirect_uri') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->oauthService->updateClient(
            actor: $actor,
            id: $client->id,
            name: $name,
            rawScopes: $scopes,
            rawGrantTypes: $grantTypes,
            redirectUri: $redirectUri,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Conta OAuth2 atualizada com sucesso.');

            return Response::redirect('/admin/oauth', 302);
        }

        $html = $this->oauthView->renderForm(
            currentUser: $actor,
            editingClient: $client,
            formData: [
                'name' => $name,
                'scopes' => $scopes,
                'grant_types' => $grantTypes,
                'redirect_uri' => $redirectUri,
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
    public function regenerateSecret(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        $client = $id !== null ? $this->oauthService->findClientById($id) : null;
        if ($client === null) {
            $this->session->flash('error', 'Conta OAuth2 não encontrada.');

            return Response::redirect('/admin/oauth', 302);
        }

        $result = $this->oauthService->regenerateSecret($actor, $client->id, $request->clientIp);
        if ($result['success'] && $result['clientId'] !== null && $result['plainSecret'] !== null) {
            $this->session->set(self::ONE_TIME_SECRET_KEY, [
                'name' => $client->name,
                'client_id' => $result['clientId'],
                'client_secret' => $result['plainSecret'],
            ]);
            $this->session->flash('success', 'Novo Client Secret gerado com sucesso. Copie-o agora.');
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível regenerar o Client Secret.');
        }

        return Response::redirect('/admin/oauth', 302);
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
            $this->session->flash('error', 'Conta OAuth2 inválida.');

            return Response::redirect('/admin/oauth', 302);
        }

        $result = $this->oauthService->toggleClientStatus($actor, $id, $request->clientIp);
        if ($result['success']) {
            $label = $result['newStatus'] === true ? 'ativada' : 'desativada';
            $this->session->flash('success', sprintf('Conta OAuth2 %s com sucesso.', $label));
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível alterar o status da conta OAuth2.');
        }

        return Response::redirect('/admin/oauth', 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function revokeClientTokens(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $id = $this->parseId($params);
        if ($id === null) {
            $this->session->flash('error', 'Conta OAuth2 inválida.');

            return Response::redirect('/admin/oauth', 302);
        }

        $result = $this->oauthService->revokeClientTokens($actor, $id, $request->clientIp);
        if ($result['success']) {
            $this->session->flash('success', sprintf('%d token(s) revogado(s) com sucesso.', $result['revokedCount']));
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível revogar os tokens.');
        }

        return Response::redirect('/admin/oauth', 302);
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
            $this->session->flash('error', 'Conta OAuth2 inválida.');

            return Response::redirect('/admin/oauth', 302);
        }

        $result = $this->oauthService->deleteClient($actor, $id, $request->clientIp);
        if ($result['success']) {
            $this->session->flash('success', 'Conta OAuth2 excluída com sucesso.');
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível excluir a conta OAuth2.');
        }

        return Response::redirect('/admin/oauth', 302);
    }

    /**
     * @param array<string, string> $params
     */
    public function revokeToken(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $tokenId = $this->parseId($params);
        if ($tokenId === null) {
            $this->session->flash('error', 'Token inválido.');

            return Response::redirect('/admin/oauth', 302);
        }

        if ($this->oauthService->revokeToken($actor, $tokenId, $request->clientIp)) {
            $this->session->flash('success', 'Token de acesso revogado com sucesso.');
        } else {
            $this->session->flash('warning', 'Token não encontrado ou já revogado.');
        }

        return Response::redirect('/admin/oauth', 302);
    }

    public function purgeExpiredTokens(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $count = $this->oauthService->purgeExpiredTokens($actor, $request->clientIp);
        $this->session->flash('info', sprintf('%d token(s) expirado(s) ou revogado(s) removido(s).', $count));

        return Response::redirect('/admin/oauth', 302);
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

    /**
     * @return ?array{client_id: string, client_secret: string, name: string}
     */
    private function pullOneTimeSecret(): ?array
    {
        $raw = $this->session->get(self::ONE_TIME_SECRET_KEY);
        $this->session->remove(self::ONE_TIME_SECRET_KEY);

        if (
            is_array($raw)
            && is_string($raw['client_id'] ?? null)
            && is_string($raw['client_secret'] ?? null)
            && is_string($raw['name'] ?? null)
        ) {
            return [
                'client_id' => $raw['client_id'],
                'client_secret' => $raw['client_secret'],
                'name' => $raw['name'],
            ];
        }

        return null;
    }
}
