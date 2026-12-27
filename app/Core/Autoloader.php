<?php

declare(strict_types=1);

namespace App\Core;

final class Autoloader
{
    private readonly string $baseDir;
    private readonly string $rootNamespace;

    public function __construct(string $baseDir, string $rootNamespace = 'App\\')
    {
        $this->baseDir = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR;
        $this->rootNamespace = trim($rootNamespace, '\\') . '\\';
    }

    public function register(): void
    {
        spl_autoload_register($this->loadClass(...));
    }

    public function loadClass(string $className): bool
    {
        if (!str_starts_with($className, $this->rootNamespace)) {
            return false;
        }

        $relativeClass = substr($className, strlen($this->rootNamespace));
        $filePath = $this->baseDir . str_replace('\\', DIRECTORY_SEPARATOR, $relativeClass) . '.php';

        if (!is_file($filePath)) {
            return false;
        }

        require_once $filePath;

        return true;
    }
}
