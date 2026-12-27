<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Services\InstallService;
use App\Views\Install\InstallView;

final readonly class InstallController
{
    public function __construct(
        private InstallService $installService,
        private InstallView $installView,
        private Session $session,
    ) {
    }

    public function show(Request $request): Response
    {
        if ($this->installService->isInstalled()) {
            return Response::redirect('/login', 302);
        }

        $diagnostics = $this->installService->runDiagnostics();
        $html = $this->installView->renderInstall(
            diagnostics: $diagnostics,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function submit(Request $request): Response
    {
        if ($this->installService->isInstalled()) {
            return Response::redirect('/login', 302);
        }

        $name = is_string($request->input('name')) ? $request->input('name') : '';
        $username = is_string($request->input('username')) ? $request->input('username') : '';
        $email = is_string($request->input('email')) ? $request->input('email') : '';
        $password = is_string($request->input('password')) ? $request->input('password') : '';
        $passwordConfirm = is_string($request->input('password_confirm')) ? $request->input('password_confirm') : '';

        $result = $this->installService->install(
            adminName: $name,
            adminUsername: $username,
            adminEmail: $email,
            adminPassword: $password,
            adminPasswordConfirm: $passwordConfirm,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash(
                'success',
                'Instalação concluída com sucesso! Faça login com a conta administradora criada.'
            );

            return Response::redirect('/login', 302);
        }

        $diagnostics = $this->installService->runDiagnostics();
        $html = $this->installView->renderInstall(
            diagnostics: $diagnostics,
            oldInput: [
                'name' => $name,
                'username' => $username,
                'email' => $email,
            ],
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
        );

        return Response::html($html, 422);
    }
}
