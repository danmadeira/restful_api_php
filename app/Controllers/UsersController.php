<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\UserManagementService;
use App\Views\Users\UsersView;

final readonly class UsersController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private UserManagementService $userService,
        private UsersView $usersView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->usersView->renderIndex(
            currentUser: $actor,
            users: $this->userService->listUsers(),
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

        $html = $this->usersView->renderForm(
            currentUser: $actor,
            editingUser: null,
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
        $username = is_string($request->input('username')) ? $request->input('username') : '';
        $email = is_string($request->input('email')) ? $request->input('email') : '';
        $password = is_string($request->input('password')) ? $request->input('password') : '';
        $passwordConfirm = is_string($request->input('password_confirm')) ? $request->input('password_confirm') : '';
        $role = is_string($request->input('role')) ? $request->input('role') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->userService->createUser(
            actor: $actor,
            name: $name,
            username: $username,
            email: $email,
            password: $password,
            passwordConfirm: $passwordConfirm,
            roleValue: $role,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Usuário criado com sucesso.');

            return Response::redirect('/admin/users', 302);
        }

        $html = $this->usersView->renderForm(
            currentUser: $actor,
            editingUser: null,
            formData: [
                'name' => $name,
                'username' => $username,
                'email' => $email,
                'role' => $role,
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

        $targetId = $this->parseId($params);
        $targetUser = $targetId !== null ? $this->userService->findUser($targetId) : null;
        if ($targetUser === null) {
            $this->session->flash('error', 'Usuário não encontrado.');

            return Response::redirect('/admin/users', 302);
        }

        $html = $this->usersView->renderForm(
            currentUser: $actor,
            editingUser: $targetUser,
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

        $targetId = $this->parseId($params);
        $targetUser = $targetId !== null ? $this->userService->findUser($targetId) : null;
        if ($targetUser === null) {
            $this->session->flash('error', 'Usuário não encontrado.');

            return Response::redirect('/admin/users', 302);
        }

        $name = is_string($request->input('name')) ? $request->input('name') : '';
        $username = is_string($request->input('username')) ? $request->input('username') : '';
        $email = is_string($request->input('email')) ? $request->input('email') : '';
        $role = is_string($request->input('role')) ? $request->input('role') : '';
        $isActive = (string) $request->input('is_active', '1') === '1';

        $result = $this->userService->updateUser(
            actor: $actor,
            targetId: $targetUser->id,
            name: $name,
            username: $username,
            email: $email,
            roleValue: $role,
            isActive: $isActive,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Dados do usuário atualizados com sucesso.');

            return Response::redirect('/admin/users', 302);
        }

        $html = $this->usersView->renderForm(
            currentUser: $actor,
            editingUser: $targetUser,
            formData: [
                'name' => $name,
                'username' => $username,
                'email' => $email,
                'role' => $role,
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
    public function showResetPassword(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $targetId = $this->parseId($params);
        $targetUser = $targetId !== null ? $this->userService->findUser($targetId) : null;
        if ($targetUser === null) {
            $this->session->flash('error', 'Usuário não encontrado.');

            return Response::redirect('/admin/users', 302);
        }

        if ($actor->id === $targetUser->id) {
            $this->session->flash('info', 'Para alterar sua própria senha, informe sua senha atual nesta página.');

            return Response::redirect('/admin/profile/password', 302);
        }

        $html = $this->usersView->renderResetPassword(
            currentUser: $actor,
            targetUser: $targetUser,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    /**
     * @param array<string, string> $params
     */
    public function resetPassword(Request $request, array $params): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $targetId = $this->parseId($params);
        $targetUser = $targetId !== null ? $this->userService->findUser($targetId) : null;
        if ($targetUser === null) {
            $this->session->flash('error', 'Usuário não encontrado.');

            return Response::redirect('/admin/users', 302);
        }

        if ($actor->id === $targetUser->id) {
            $this->session->flash('info', 'Para alterar sua própria senha, informe sua senha atual nesta página.');

            return Response::redirect('/admin/profile/password', 302);
        }

        $newPassword = is_string($request->input('new_password')) ? $request->input('new_password') : '';
        $confirmPassword = is_string($request->input('confirm_password')) ? $request->input('confirm_password') : '';

        $result = $this->userService->resetPassword(
            actor: $actor,
            targetId: $targetUser->id,
            newPassword: $newPassword,
            confirmPassword: $confirmPassword,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', sprintf('Senha de "%s" redefinida com sucesso.', $targetUser->username));

            return Response::redirect('/admin/users', 302);
        }

        $html = $this->usersView->renderResetPassword(
            currentUser: $actor,
            targetUser: $targetUser,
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

        $targetId = $this->parseId($params);
        if ($targetId === null) {
            $this->session->flash('error', 'Usuário inválido.');

            return Response::redirect('/admin/users', 302);
        }

        $result = $this->userService->toggleStatus($actor, $targetId, $request->clientIp);
        if ($result['success']) {
            $statusLabel = $result['newStatus'] === true ? 'ativado' : 'desativado';
            $this->session->flash('success', sprintf('Usuário %s com sucesso.', $statusLabel));
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível alterar o status do usuário.');
        }

        return Response::redirect('/admin/users', 302);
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

        $targetId = $this->parseId($params);
        if ($targetId === null) {
            $this->session->flash('error', 'Usuário inválido.');

            return Response::redirect('/admin/users', 302);
        }

        $result = $this->userService->deleteUser($actor, $targetId, $request->clientIp);
        if ($result['success']) {
            $this->session->flash('success', 'Usuário excluído com sucesso.');
        } else {
            $this->session->flash('error', $result['error'] ?? 'Não foi possível excluir o usuário.');
        }

        return Response::redirect('/admin/users', 302);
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
}
