<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\EndpointStoreInterface;
use App\Models\User;
use App\Services\AuthProviderInterface;
use App\Services\SettingsService;
use App\Views\Settings\DocsView;

final readonly class DocsController
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private EndpointStoreInterface $endpointStore,
        private SettingsService $settingsService,
        private DocsView $docsView,
        private Session $session,
        private string $appUrl,
    ) {
    }

    public function index(Request $request): Response
    {
        $actor = $this->requireActor();
        if ($actor === null) {
            return Response::redirect('/login', 302);
        }

        $baseUrl = rtrim($this->appUrl, '/');
        if ($baseUrl === '') {
            $baseUrl = 'http://localhost:8000';
        }

        $activeEndpoints = $this->endpointStore->findAllActiveEndpoints();
        $allActiveMethods = $this->endpointStore->findAllActiveMethods();

        /** @var array<int, list<ApiEndpointMethod>> $methodsByEndpoint */
        $methodsByEndpoint = [];
        foreach ($allActiveMethods as $method) {
            if ($method->isActive) {
                $methodsByEndpoint[$method->endpointId][] = $method;
            }
        }

        $documentedEndpoints = [];

        foreach ($activeEndpoints as $endpoint) {
            $methods = $methodsByEndpoint[$endpoint->id] ?? [];
            $activeMethods = [];

            foreach ($methods as $method) {
                $activeMethods[] = [
                    'method' => $method,
                    'curl' => self::buildCurlExample($baseUrl, $endpoint, $method),
                ];
            }

            if ($activeMethods === []) {
                continue;
            }

            $documentedEndpoints[] = [
                'endpoint' => $endpoint,
                'params' => self::extractPathParams($endpoint->path),
                'methods' => $activeMethods,
            ];
        }

        $html = $this->docsView->renderIndex(
            currentUser: $actor,
            baseUrl: $baseUrl,
            documentedEndpoints: $documentedEndpoints,
            corsSettings: [
                'origins' => $this->settingsService->corsAllowedOrigins(),
                'methods' => $this->settingsService->corsAllowedMethods(),
                'headers' => $this->settingsService->corsAllowedHeaders(),
            ],
            rateLimitPerMinute: $this->settingsService->rateLimitRequestsPerMinute(),
            oauthTtlSeconds: $this->settingsService->oauthTokenTtlSeconds(),
            flashes: $this->session->pullAllFlashes(),
        );

        return Response::html($html, 200);
    }

    /**
     * @return list<string>
     */
    public static function extractPathParams(string $path): array
    {
        $matches = [];
        if (preg_match_all('/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/', $path, $matches) < 1) {
            return [];
        }

        return array_values(array_unique($matches[1]));
    }

    public static function buildCurlExample(string $baseUrl, ApiEndpoint $endpoint, ApiEndpointMethod $method): string
    {
        $samplePath = preg_replace('/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/', '123', $endpoint->path) ?? $endpoint->path;
        $url = rtrim($baseUrl, '/') . $samplePath;

        $lines = [
            sprintf("curl -X %s '%s'", $method->httpMethod, $url),
            "  -H 'Accept: application/json'",
        ];

        if ($method->requiresOAuth) {
            $lines[] = "  -H 'Authorization: Bearer SEU_ACCESS_TOKEN'";
        }

        if (in_array($method->httpMethod, ['POST', 'PUT', 'PATCH'], true)) {
            $lines[] = "  -H 'Content-Type: application/json'";
            $lines[] = "  -d '{\"exemplo\": \"valor\"}'";
        }

        return implode(" \\\n", $lines);
    }

    private function requireActor(): ?User
    {
        return $this->authProvider->currentUser();
    }
}
