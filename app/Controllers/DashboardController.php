<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\DashboardRepository;
use App\Services\AuthProviderInterface;
use App\Views\Dashboard\DashboardView;

final readonly class DashboardController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private DashboardRepository $dashboardRepository,
        private DashboardView $dashboardView,
        private Session $session,
    ) {
    }

    public function index(Request $request): Response
    {
        $user = $this->authProvider->currentUser();
        if ($user === null) {
            return Response::redirect('/login', 302);
        }

        $metrics = $this->dashboardRepository->getSummaryMetrics();
        $auditEvents = $user->role->canViewAuditLogs()
            ? $this->dashboardRepository->getRecentAuditEvents(10)
            : [];

        $html = $this->dashboardView->renderDashboard(
            user: $user,
            metrics: $metrics,
            auditEvents: $auditEvents,
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }
}
