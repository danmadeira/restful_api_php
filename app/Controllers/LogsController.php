<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\LogService;
use App\Services\SettingsService;
use App\Views\Logs\LogsView;

final readonly class LogsController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private LogService $logService,
        private SettingsService $settingsService,
        private LogsView $logsView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $requestedTab = strtolower(trim((string) $request->queryParam('tab', 'requests')));
        if (!in_array($requestedTab, ['requests', 'audit', 'errors'], true)) {
            $requestedTab = 'requests';
        }

        if ($requestedTab === 'audit' && !$actor->role->canViewAuditLogs()) {
            return Response::html($this->logsView->renderForbidden($actor, 'Logs de auditoria são restritos a administradores.'), 403);
        }

        if ($requestedTab === 'errors' && !$actor->role->canViewErrorLogs()) {
            return Response::html($this->logsView->renderForbidden($actor, 'Logs de erro do sistema são restritos a administradores.'), 403);
        }

        $page = max(1, (int) $request->queryParam('page', '1'));
        $retentionDays = $this->settingsService->logRetentionDays();

        $requestLogsData = null;
        $auditLogsData = null;
        $errorFiles = [];
        $selectedErrorFile = null;
        $errorLogContent = null;

        if ($requestedTab === 'requests') {
            $requestLogsData = $this->logService->listApiRequestLogs(
                rawFilters: [
                    'path' => $request->queryParam('path', ''),
                    'http_method' => $request->queryParam('http_method', ''),
                    'status' => $request->queryParam('status', ''),
                    'client_id' => $request->queryParam('client_id', ''),
                    'date_from' => $request->queryParam('date_from', ''),
                    'date_to' => $request->queryParam('date_to', ''),
                ],
                page: $page,
                perPage: 25,
            );
        } elseif ($requestedTab === 'audit') {
            $auditLogsData = $this->logService->listAuditLogs(
                actor: $actor,
                rawFilters: [
                    'action' => $request->queryParam('action', ''),
                    'entity_type' => $request->queryParam('entity_type', ''),
                    'username' => $request->queryParam('username', ''),
                    'date_from' => $request->queryParam('date_from', ''),
                    'date_to' => $request->queryParam('date_to', ''),
                ],
                page: $page,
                perPage: 25,
            );
        } else {
            $errorFiles = $this->logService->listErrorLogFiles($actor);
            $requestedFile = trim((string) $request->queryParam('file', ''));
            if ($requestedFile === '' && $errorFiles !== []) {
                $requestedFile = $errorFiles[0]['name'];
            }
            if ($requestedFile !== '') {
                $selectedErrorFile = $requestedFile;
                $errorLogContent = $this->logService->readErrorLogFile($actor, $requestedFile, maxEntries: 150);
            }
        }

        $html = $this->logsView->renderIndex(
            currentUser: $actor,
            activeTab: $requestedTab,
            retentionDays: $retentionDays,
            requestLogsData: $requestLogsData,
            auditLogsData: $auditLogsData,
            errorFiles: $errorFiles,
            selectedErrorFile: $selectedErrorFile,
            errorLogContent: $errorLogContent,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    public function purgeApiLogs(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $mode = trim((string) $request->input('mode', 'retention'));
        $retentionDays = $this->settingsService->logRetentionDays();

        $result = $this->logService->purgeApiRequestLogs(
            actor: $actor,
            mode: $mode,
            retentionDays: $retentionDays,
            clientIp: $request->clientIp,
        );

        if ($result['success']) {
            $msg = $mode === 'all'
                ? sprintf('Expurgo concluído: %d registro(s) de log removidos.', $result['deleted'])
                : sprintf('Expurgo por retenção (%d dias) concluído: %d registro(s) removidos.', $retentionDays, $result['deleted']);
            $this->session->flash('success', $msg);
        } else {
            $this->session->flash('error', $result['error'] ?? 'Falha ao expurgar logs.');
        }

        return Response::redirect('/admin/logs?tab=requests', 302);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }
}
