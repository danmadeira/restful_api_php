<?php

declare(strict_types=1);

namespace App\Views\Layout;

use App\Core\Csrf;
use App\Core\Request;
use App\Core\Security;

abstract class BaseView
{
    protected readonly string $baseUrlPath;

    public function __construct(
        protected readonly Security $security,
        protected readonly Csrf $csrf,
        string $baseUrlPath = '',
    ) {
        $this->baseUrlPath = Request::normalizeBasePath($baseUrlPath);
    }

    protected function e(mixed $value): string
    {
        return $this->security->escape($value);
    }

    protected function url(string $path): string
    {
        if ($path === '' || $path === '/') {
            return $this->baseUrlPath === '' ? '/' : $this->baseUrlPath . '/';
        }

        if (!str_starts_with($path, '/') || str_starts_with($path, '//')) {
            return $path;
        }

        return $this->baseUrlPath . $path;
    }

    protected function echoCsrfField(): void
    {
        echo '<input type="hidden" name="' . $this->e(Csrf::FIELD_NAME) . '" value="' . $this->e($this->csrf->getToken()) . '">';
    }

    protected function echoMethodField(string $httpMethod): void
    {
        echo '<input type="hidden" name="_method" value="' . $this->e(strtoupper($httpMethod)) . '">';
    }

    protected function capture(callable $renderer): string
    {
        ob_start();
        try {
            $renderer();
            $output = ob_get_clean();

            return is_string($output) ? $output : '';
        } catch (\Throwable $e) {
            if (ob_get_level() > 0) {
                ob_end_clean();
            }

            throw $e;
        }
    }
}
