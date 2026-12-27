<?php

declare(strict_types=1);

namespace App\Views\Layout;

use App\Models\User;

final class Header extends BaseView
{
    public function render(User $user, string $pageTitle): void
    {
        echo '<header class="topbar">';
        echo '<div class="topbar-left">';
        echo '<button type="button" class="btn-icon sidebar-toggle" data-sidebar-toggle aria-label="Alternar menu">&#9776;</button>';
        echo '<h1 class="topbar-title">' . $this->e($pageTitle) . '</h1>';
        echo '</div>';

        echo '<div class="topbar-right">';
        echo '<div class="user-chip">';
        echo '<span class="user-name">' . $this->e($user->name) . '</span>';
        echo '<span class="badge badge-role">' . $this->e($user->role->label()) . '</span>';
        echo '</div>';

        echo '<a class="btn btn-secondary btn-sm" href="' . $this->e($this->url('/admin/profile/password')) . '">Alterar Senha</a>';

        echo '<form method="post" action="' . $this->e($this->url('/logout')) . '" class="inline-form">';
        $this->echoCsrfField();
        echo '<button type="submit" class="btn btn-danger btn-sm">Sair</button>';
        echo '</form>';

        echo '</div>';
        echo '</header>';
    }
}
