<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Core\Request;
use App\Core\Response;
use App\Core\Session;
use App\Services\AuthProviderInterface;

final readonly class AuthMiddleware
{
    public function __construct(
        private AuthProviderInterface $authProvider,
        private Session $session,
    ) {
    }

    public function __invoke(Request $request, callable $next): Response
    {
        $user = $this->authProvider->currentUser();
        if ($user === null) {
            if ($request->expectsJson()) {
                return Response::errorJson(
                    errorCode: 'unauthorized',
                    message: 'Autenticação necessária.',
                    status: 401,
                );
            }

            $this->session->flash('warning', 'Faça login para acessar esta página.');

            return Response::redirect('/login', 302);
        }

        return $next($request);
    }
}
