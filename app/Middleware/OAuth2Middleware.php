<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Core\Request;
use App\Core\Response;
use App\Services\OAuth2Service;
use Closure;

final readonly class OAuth2Middleware
{
    private ?Closure $onAuthenticated;

    public function __construct(
        private OAuth2Service $oauthService,
        private ?string $requiredScope = null,
        ?callable $onAuthenticated = null,
    ) {
        $this->onAuthenticated = $onAuthenticated !== null ? Closure::fromCallable($onAuthenticated) : null;
    }

    public function __invoke(Request $request, callable $next): Response
    {
        $result = $this->oauthService->validateBearerToken(
            plainToken: $request->bearerToken(),
            requiredScope: $this->requiredScope,
        );

        if (!$result['valid']) {
            $headers = [];
            if ($result['status'] === 401) {
                $headers['WWW-Authenticate'] = 'Bearer realm="API"';
            } elseif ($result['status'] === 403 && $this->requiredScope !== null && trim($this->requiredScope) !== '') {
                $headers['WWW-Authenticate'] = sprintf(
                    'Bearer error="insufficient_scope", scope="%s"',
                    str_replace('"', '', trim($this->requiredScope))
                );
            }

            return Response::errorJson(
                errorCode: $result['error'] ?? 'unauthorized',
                message: $result['message'] ?? 'Acesso não autorizado.',
                status: $result['status'],
                headers: $headers,
            );
        }

        if ($this->onAuthenticated !== null && $result['auth'] !== null) {
            ($this->onAuthenticated)($result['auth']);
        }

        return $next($request);
    }
}
