<?php

declare(strict_types=1);

namespace App\Views\Layout;

use App\Models\User;

final class Sidebar extends BaseView
{
    public function render(User $user, string $currentPath, string $appName = 'RESTful Builder'): void
    {
        $items = [
            ['label' => 'Dashboard', 'href' => '/admin/dashboard', 'visible' => true],
            ['label' => 'Endpoints & Rotinas', 'href' => '/admin/endpoints', 'visible' => true],
            ['label' => 'Bancos de Dados', 'href' => '/admin/databases', 'visible' => $user->role->canManageDatabases()],
            ['label' => 'Contas OAuth2', 'href' => '/admin/oauth', 'visible' => $user->role->canManageOAuth()],
            ['label' => 'Logs & Auditoria', 'href' => '/admin/logs', 'visible' => true],
            ['label' => 'Documentação API', 'href' => '/admin/docs', 'visible' => true],
            ['label' => 'Usuários', 'href' => '/admin/users', 'visible' => $user->role->canManageUsers()],
            ['label' => 'Configurações', 'href' => '/admin/settings', 'visible' => $user->role->canManageSettings()],
        ];

        echo '<aside class="sidebar" id="app-sidebar" aria-label="Menu principal">';
        echo '<div class="sidebar-brand">';
        echo '<a href="' . $this->e($this->url('/admin/dashboard')) . '" class="brand-link">';
        echo '<span class="brand-mark">API</span>';
        echo '<span class="brand-name">' . $this->e($appName) . '</span>';
        echo '</a>';
        echo '</div>';

        echo '<nav class="sidebar-nav">';
        echo '<ul class="nav-list">';
        foreach ($items as $item) {
            if (!$item['visible']) {
                continue;
            }

            $isActive = $currentPath === $item['href']
                || str_starts_with($currentPath, $item['href'] . '/');
            $linkClass = $isActive ? 'nav-link active' : 'nav-link';

            echo '<li class="nav-item">';
            echo '<a href="' . $this->e($this->url($item['href'])) . '" class="' . $linkClass . '">';
            echo $this->e($item['label']);
            echo '</a>';
            echo '</li>';
        }
        echo '</ul>';
        echo '</nav>';

        echo '<div class="sidebar-footer">';
        echo '<span class="sidebar-meta">PHP ' . $this->e(PHP_VERSION) . '</span>';
        echo '</div>';
        echo '</aside>';
    }
}
