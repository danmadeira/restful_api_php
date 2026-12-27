<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Core\Request;
use App\Core\Response;
use App\Models\UserRole;
use App\Services\AuthProviderInterface;

final readonly class RoleMiddleware
{
    /**
     * @param list<UserRole> $allowedRoles
     */
    public function __construct(
        private AuthProviderInterface $authProvider,
        private array $allowedRoles,
    ) {
    }

    public function __invoke(Request $request, callable $next): Response
    {
        $user = $this->authProvider->currentUser();
        if ($user === null) {
            if ($request->expectsJson()) {
                return Response::errorJson('unauthorized', 'Autenticação necessária.', 401);
            }

            return Response::redirect('/login', 302);
        }

        if (!in_array($user->role, $this->allowedRoles, true)) {
            if ($request->expectsJson()) {
                return Response::errorJson(
                    errorCode: 'forbidden',
                    message: 'Você não tem permissão para executar esta ação.',
                    status: 403,
                );
            }

            return Response::text(
                '403 — Acesso negado: seu perfil não possui permissão para este recurso.',
                403
            );
        }

        return $next($request);
    }
}
