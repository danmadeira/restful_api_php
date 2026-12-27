<?php

declare(strict_types=1);

namespace App\Views\Layout;

final class Footer extends BaseView
{
    public function render(): void
    {
        echo '<footer class="app-footer">';
        echo '<p>PHP RESTful API Builder &mdash; Vanilla PHP 8.4+ OOP</p>';
        echo '</footer>';
    }
}
