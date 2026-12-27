<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Core\Csrf;
use App\Core\Request;
use App\Core\Response;

final readonly class CsrfMiddleware
{
    /** @var list<string> */
    private const array PROTECTED_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(
        private Csrf $csrf,
    ) {
    }

    public function __invoke(Request $request, callable $next): Response
    {
        if (!in_array($request->method, self::PROTECTED_METHODS, true)) {
            return $next($request);
        }

        if (!$this->csrf->validateRequest($request)) {
            if ($request->expectsJson()) {
                return Response::errorJson(
                    errorCode: 'invalid_csrf_token',
                    message: 'Token CSRF ausente ou inválido.',
                    status: 403,
                );
            }

            return Response::text(
                '403 — Requisição bloqueada: token CSRF ausente ou inválido. Recarregue a página e tente novamente.',
                403
            );
        }

        return $next($request);
    }
}
