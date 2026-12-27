<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\SettingsService;
use App\Views\Settings\SettingsView;

final readonly class SettingsController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private SettingsService $settingsService,
        private SettingsView $settingsView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $html = $this->settingsView->renderIndex(
            currentUser: $actor,
            settings: $this->settingsService->getAll(forceReload: true),
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function update(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $input = [];
        foreach (array_keys(SettingsService::DEFAULTS) as $key) {
            $input[$key] = is_string($request->input($key)) ? $request->input($key) : (string) $request->input($key, '');
        }

        $result = $this->settingsService->updateSettings(
            actor: $actor,
            input: $input,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $this->session->flash('success', 'Configurações globais atualizadas com sucesso.');

            return Response::redirect('/admin/settings', 302);
        }

        $html = $this->settingsView->renderIndex(
            currentUser: $actor,
            settings: $input,
            flashes: $this->session->pullAllFlashes(),
            errors: $result['errors'],
        );

        return Response::html($html, 422);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }
}
