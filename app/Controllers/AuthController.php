<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\RateLimitStoreInterface;
use App\Services\AuthService;
use App\Services\InstallService;
use App\Views\Auth\AuthView;
use Throwable;

final readonly class AuthController
{
    public function __construct(
        private AuthService $authService,
        private InstallService $installService,
        private AuthView $authView,
        private Session $session,
        private RateLimitStoreInterface $rateLimitStore,
    ) {
    }

    public function showLogin(Request $request): Response
    {
        if (!$this->installService->isInstalled()) {
            return Response::redirect('/install', 302);
        }

        if ($this->authService->currentUser() !== null) {
            return Response::redirect('/admin/dashboard', 302);
        }

        $flashes = $this->session->pullAllFlashes();
        if ($request->queryParam('logged_out') === '1' && !isset($flashes['info'])) {
            $flashes['info'] = 'Sessão encerrada com sucesso.';
        }

        $html = $this->authView->renderLogin(
            flashes: $flashes,
        );

        return Response::html($html, 200);
    }

    public function login(Request $request): Response
    {
        if (!$this->installService->isInstalled()) {
            return Response::redirect('/install', 302);
        }

        $login = is_string($request->input('login')) ? $request->input('login') : '';
        $password = is_string($request->input('password')) ? $request->input('password') : '';

        $result = $this->authService->attemptLogin($login, $password, $request->clientIp);
        if ($result['success']) {
            try {
                $this->rateLimitStore->reset('login:' . $request->clientIp);
            } catch (Throwable) {
                // Não bloqueia login caso o reset do bucket falhe
            }

            $this->session->flash('success', 'Bem-vindo(a) ao PHP RESTful API Builder.');

            return Response::redirect('/admin/dashboard', 302);
        }

        $html = $this->authView->renderLogin(
            oldLogin: $login,
            flashes: $this->session->pullAllFlashes(),
            errors: [$result['error'] ?? 'Falha na autenticação.'],
        );

        return Response::html($html, 401);
    }

    public function logout(Request $request): Response
    {
        $this->authService->logout($request->clientIp);

        return Response::redirect('/login?logged_out=1', 302);
    }

    public function showChangePassword(Request $request): Response
    {
        $user = $this->authService->currentUser();
        if ($user === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->authView->renderChangePassword(
            user: $user,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function changePassword(Request $request): Response
    {
        $user = $this->authService->currentUser();
        if ($user === null) {
            return Response::redirect('/login', 302);
        }

        $currentPassword = is_string($request->input('current_password')) ? $request->input('current_password') : '';
        $newPassword = is_string($request->input('new_password')) ? $request->input('new_password') : '';
        $confirmPassword = is_string($request->input('confirm_password')) ? $request->input('confirm_password') : '';

        $result = $this->authService->changeOwnPassword(
            user: $user,
            currentPassword: $currentPassword,
            newPassword: $newPassword,
            confirmPassword: $confirmPassword,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Senha alterada com sucesso.');

            return Response::redirect('/admin/profile/password', 302);
        }

        $html = $this->authView->renderChangePassword(
            user: $user,
            flashes: $this->session->pullAllFlashes(),
            errors: [$result['error'] ?? 'Não foi possível alterar a senha.'],
        );

        return Response::html($html, 422);
    }
}
