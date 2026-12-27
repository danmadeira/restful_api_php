<?php

declare(strict_types=1);

namespace App\Views\Layout;

final class Alerts extends BaseView
{
    /**
     * @param array<string, string> $flashes
     * @param list<string> $errors
     */
    public function render(array $flashes = [], array $errors = []): void
    {
        if ($flashes === [] && $errors === []) {
            return;
        }

        echo '<div class="alerts-stack" role="status" aria-live="polite">';

        foreach ($flashes as $type => $message) {
            $cssType = match ($type) {
                'success', 'error', 'warning', 'info' => $type,
                default => 'info',
            };

            echo '<div class="alert alert-' . $this->e($cssType) . '">';
            echo '<span class="alert-text">' . $this->e($message) . '</span>';
            echo '<button type="button" class="alert-close" data-dismiss-alert aria-label="Fechar aviso">&times;</button>';
            echo '</div>';
        }

        if ($errors !== []) {
            echo '<div class="alert alert-error" role="alert">';
            echo '<div class="alert-text">';
            echo '<strong>Verifique os seguintes pontos:</strong>';
            echo '<ul class="alert-list">';
            foreach ($errors as $error) {
                echo '<li>' . $this->e($error) . '</li>';
            }
            echo '</ul>';
            echo '</div>';
            echo '</div>';
        }

        echo '</div>';
    }
}
