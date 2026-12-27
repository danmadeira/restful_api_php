<?php

declare(strict_types=1);

namespace App\Views\Settings;

use App\Core\Csrf;
use App\Core\Security;
use App\Models\ApiEndpoint;
use App\Models\ApiEndpointMethod;
use App\Models\User;
use App\Views\Layout\BaseView;
use App\Views\Layout\LayoutView;

final class DocsView extends BaseView
{
    public function __construct(
        Security $security,
        Csrf $csrf,
        private readonly LayoutView $layout,
    ) {
        parent::__construct($security, $csrf, $layout->baseUrlPath());
    }

    /**
     * @param list<array{
     *     endpoint: ApiEndpoint,
     *     params: list<string>,
     *     methods: list<array{method: ApiEndpointMethod, curl: string}>
     * }> $documentedEndpoints
     * @param array{origins: string, methods: string, headers: string} $corsSettings
     * @param array<string, string> $flashes
     */
    public function renderIndex(
        User $currentUser,
        string $baseUrl,
        array $documentedEndpoints,
        array $corsSettings,
        int $rateLimitPerMinute,
        int $oauthTtlSeconds,
        array $flashes = [],
    ): string {
        $tokenCurl = sprintf(
            "curl -X POST '%s/oauth/token' \\\n  -H 'Content-Type: application/x-www-form-urlencoded' \\\n  -d 'grant_type=client_credentials&client_id=SEU_CLIENT_ID&client_secret=SEU_CLIENT_SECRET&scope=read'",
            rtrim($baseUrl, '/')
        );

        return $this->layout->renderPanel(
            title: 'Documentação Dinâmica da API',
            user: $currentUser,
            currentPath: '/admin/docs',
            contentRenderer: function () use (
                $baseUrl,
                $documentedEndpoints,
                $corsSettings,
                $rateLimitPerMinute,
                $oauthTtlSeconds,
                $tokenCurl,
                $currentUser
            ): void {
                echo '<section class="card">';
                echo '<h2 class="card-title">Referência Automática de Endpoints REST</h2>';
                echo '<p class="card-subtitle">Gerada em tempo real a partir dos endpoints e verbos HTTP ativos. URL Base configurada: <code>' . $this->e($baseUrl) . '</code>.</p>';

                echo '<div class="metrics-strip">';
                echo '<div class="metric-pill"><span class="metric-label">Rate Limit</span><strong class="metric-value">' . $this->e($rateLimitPerMinute) . '/min</strong></div>';
                echo '<div class="metric-pill"><span class="metric-label">TTL OAuth2</span><strong class="metric-value">' . $this->e($oauthTtlSeconds) . 's</strong></div>';
                echo '<div class="metric-pill"><span class="metric-label">CORS Origin</span><strong class="metric-value-sm"><code>' . $this->e($corsSettings['origins']) . '</code></strong></div>';
                echo '</div>';

                echo '<div class="info-box">';
                echo '<div class="card-header-row">';
                echo '<h4>Autenticação OAuth2 (RFC 6749 — <code>client_credentials</code>)</h4>';
                echo '<button type="button" class="btn btn-secondary btn-xs" data-copy-target="curl-oauth-token">Copiar curl</button>';
                echo '</div>';
                echo '<p>Para rotas protegidas, solicite um token Bearer em <code>POST /oauth/token</code> e envie o cabeçalho <code>Authorization: Bearer &lt;access_token&gt;</code>.</p>';
                echo '<pre class="code-block" id="curl-oauth-token">' . $this->e($tokenCurl) . '</pre>';
                echo '</div>';

                echo '<div class="info-box">';
                echo '<h4>Envelope Padrão de Erros JSON</h4>';
                echo '<pre class="code-block">' . $this->e("{\n  \"error\": \"unauthorized\",\n  \"message\": \"Token de acesso ausente ou inválido.\",\n  \"status\": 401\n}") . '</pre>';
                echo '</div>';
                echo '</section>';

                if ($documentedEndpoints === []) {
                    echo '<section class="card">';
                    echo '<p class="empty-state">Nenhum endpoint com verbo HTTP ativo encontrado ainda. Cadastre e ative endpoints em <a href="' . $this->e($this->url('/admin/endpoints')) . '">Endpoints &amp; Rotinas</a>.</p>';
                    echo '</section>';

                    return;
                }

                $canTest = $currentUser->role->canUseApiTester();

                foreach ($documentedEndpoints as $entry) {
                    $ep = $entry['endpoint'];
                    $pathParams = $entry['params'];
                    $methods = $entry['methods'];

                    echo '<section class="card">';
                    echo '<div class="card-header-row">';
                    echo '<div>';
                    echo '<h3 class="card-title"><code>' . $this->e($ep->path) . '</code></h3>';
                    if ($ep->description !== null && $ep->description !== '') {
                        echo '<p class="card-subtitle">' . $this->e($ep->description) . '</p>';
                    }
                    echo '</div>';
                    echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $ep->id)) . '" class="btn btn-secondary btn-xs">Abrir Endpoint</a>';
                    echo '</div>';

                    if ($pathParams !== []) {
                        echo '<p class="doc-meta"><strong>Parâmetros dinâmicos na URL:</strong> ';
                        foreach ($pathParams as $param) {
                            echo '<span class="badge badge-muted">{' . $this->e($param) . '}</span> ';
                        }
                        echo '</p>';
                    }

                    foreach ($methods as $item) {
                        $m = $item['method'];
                        $curl = $item['curl'];
                        $methodClass = 'badge-method-' . strtolower($m->httpMethod);
                        $copyId = 'curl-ep-' . $ep->id . '-m-' . $m->id;

                        echo '<div class="doc-method-box">';
                        echo '<div class="card-header-row">';
                        echo '<div class="actions-cell">';
                        echo '<span class="badge ' . $this->e($methodClass) . '">' . $this->e($m->httpMethod) . '</span>';
                        echo '<code>' . $this->e($ep->path) . '</code>';
                        if ($m->requiresOAuth) {
                            $scopeLabel = $m->requiredScope !== null ? 'OAuth2 (escopo: ' . $m->requiredScope . ')' : 'OAuth2 Bearer';
                            echo '<span class="badge badge-warning">' . $this->e($scopeLabel) . '</span>';
                        } else {
                            echo '<span class="badge badge-muted">Pública</span>';
                        }
                        echo '</div>';

                        echo '<div class="actions-cell">';
                        if ($canTest) {
                            echo '<a href="' . $this->e($this->url('/admin/endpoints/' . $ep->id . '/methods/' . $m->id . '/routine#api-tester')) . '" class="btn btn-primary btn-xs">Testar no API Tester</a>';
                        }
                        echo '<button type="button" class="btn btn-secondary btn-xs" data-copy-target="' . $this->e($copyId) . '">Copiar curl</button>';
                        echo '</div>';
                        echo '</div>';

                        $defaultHeaders = $m->parsedDefaultHeaders();
                        if ($defaultHeaders !== []) {
                            echo '<p class="text-muted-sm"><strong>Cabeçalhos padrão de resposta:</strong> ';
                            $pairs = [];
                            foreach ($defaultHeaders as $hk => $hv) {
                                $pairs[] = $hk . ': ' . $hv;
                            }
                            echo '<code>' . $this->e(implode(' | ', $pairs)) . '</code></p>';
                        }

                        echo '<pre class="code-block" id="' . $this->e($copyId) . '">' . $this->e($curl) . '</pre>';
                        echo '</div>';
                    }

                    echo '</section>';
                }
            },
            flashes: $flashes,
        );
    }
}
