<?php

declare(strict_types=1);

namespace App\Views\Layout;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\User;

final class LayoutView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly Header $header,
        private readonly Sidebar $sidebar,
        private readonly Footer $footer,
        private readonly Alerts $alerts,
        private readonly string $appName = 'PHP RESTful API Builder',
        string $baseUrlPath = '',
    ) {
        parent::__construct($security, $csrf, $baseUrlPath);
    }

    public function baseUrlPath(): string
    {
        return $this->baseUrlPath;
    }

    /**
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderPanel(
        string $title,
        User $user,
        string $currentPath,
        callable $contentRenderer,
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->capture(function () use ($title, $user, $currentPath, $contentRenderer, $flashes, $errors): void {
            $this->echoDocumentHead($title . ' — ' . $this->appName);
            echo '<body class="panel-body">';
            echo '<div class="app-shell">';
            $this->sidebar->render($user, $currentPath, $this->appName);
            echo '<div class="app-main">';
            $this->header->render($user, $title);
            echo '<main class="app-content">';
            $this->alerts->render($flashes, $errors);
            $contentRenderer();
            echo '</main>';
            $this->footer->render();
            echo '</div>';
            echo '</div>';
            echo '<script src="' . $this->e($this->url('/assets/js/app.js')) . '" defer></script>';
            echo '</body></html>';
        });
    }

    /**
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function renderPublic(
        string $title,
        callable $contentRenderer,
        array $flashes = [],
        array $errors = [],
    ): string {
        return $this->capture(function () use ($title, $contentRenderer, $flashes, $errors): void {
            $this->echoDocumentHead($title . ' — ' . $this->appName);
            echo '<body class="public-body">';
            echo '<main class="public-shell">';
            echo '<div class="public-brand">';
            echo '<span class="brand-mark">API</span>';
            echo '<h1>' . $this->e($this->appName) . '</h1>';
            echo '</div>';
            $this->alerts->render($flashes, $errors);
            $contentRenderer();
            echo '</main>';
            echo '<script src="' . $this->e($this->url('/assets/js/app.js')) . '" defer></script>';
            echo '</body></html>';
        });
    }

    private function echoDocumentHead(string $fullTitle): void
    {
        echo '<!DOCTYPE html>';
        echo '<html lang="pt-BR">';
        echo '<head>';
        echo '<meta charset="UTF-8">';
        echo '<meta name="viewport" content="width=device-width, initial-scale=1.0">';
        echo '<meta name="app-base-path" content="' . $this->e($this->baseUrlPath) . '">';
        echo '<title>' . $this->e($fullTitle) . '</title>';
        echo '<link rel="stylesheet" href="' . $this->e($this->url('/assets/css/app.css')) . '">';
        echo '</head>';
    }
}
