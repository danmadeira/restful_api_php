<?php

declare(strict_types=1);

/**
 * Roteador local para o servidor embutido do PHP:
 * php -S localhost:8000 -t public_html router.php
 */

$requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$requestPath = is_string($requestPath) ? rawurldecode($requestPath) : '/';

$baseUrlPath = '';
$envFile = __DIR__ . '/.env';
if (is_file($envFile) && is_readable($envFile)) {
    require_once __DIR__ . '/app/Core/EnvLoader.php';
    $envLoader = new App\Core\EnvLoader();
    $envData = $envLoader->loadIfExists($envFile);
    $appUrl = trim($envData['APP_URL'] ?? '');
    if ($appUrl !== '') {
        $parsedBase = parse_url($appUrl, PHP_URL_PATH);
        if (is_string($parsedBase) && $parsedBase !== '' && $parsedBase !== '/') {
            $baseUrlPath = rtrim(preg_replace('#/+#', '/', '/' . ltrim($parsedBase, '/')) ?? '', '/');
        }
    }
}

$assetLookupPath = $requestPath;
$servedUnderSubpath = false;
if ($baseUrlPath !== '' && str_starts_with($requestPath, $baseUrlPath . '/')) {
    $assetLookupPath = substr($requestPath, strlen($baseUrlPath));
    $servedUnderSubpath = true;
}

$publicDir = realpath(__DIR__ . '/public_html');
if ($publicDir !== false && $assetLookupPath !== '/' && $assetLookupPath !== '') {
    $relativePath = ltrim($assetLookupPath, '/');
    $segments = explode('/', $relativePath);
    $hasHiddenSegment = false;
    foreach ($segments as $segment) {
        if ($segment !== '' && str_starts_with($segment, '.')) {
            $hasHiddenSegment = true;
            break;
        }
    }

    $candidatePath = realpath($publicDir . DIRECTORY_SEPARATOR . $relativePath);
    $ext = $candidatePath !== false ? strtolower(pathinfo($candidatePath, PATHINFO_EXTENSION)) : '';
    $blockedExtensions = ['sql', 'log', 'md', 'bak', 'ini', 'sh', 'lock'];
    if (
        !$hasHiddenSegment
        && $candidatePath !== false
        && str_starts_with($candidatePath, $publicDir . DIRECTORY_SEPARATOR)
        && is_file($candidatePath)
        && $ext !== 'php'
        && !in_array($ext, $blockedExtensions, true)
    ) {
        if (!$servedUnderSubpath) {
            return false;
        }

        $mimeType = match ($ext) {
            'css' => 'text/css; charset=UTF-8',
            'js' => 'application/javascript; charset=UTF-8',
            'json' => 'application/json; charset=UTF-8',
            'svg' => 'image/svg+xml',
            'png' => 'image/png',
            'jpg', 'jpeg' => 'image/jpeg',
            'ico' => 'image/x-icon',
            default => (string) (mime_content_type($candidatePath) ?: 'application/octet-stream'),
        };

        header('Content-Type: ' . $mimeType);
        header('X-Content-Type-Options: nosniff');
        readfile($candidatePath);

        return true;
    }
}

require __DIR__ . '/public_html/index.php';
