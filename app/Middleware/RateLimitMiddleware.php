<?php

declare(strict_types=1);

namespace App\Middleware;

use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Models\RateLimitStoreInterface;
use Throwable;

final readonly class RateLimitMiddleware
{
    public function __construct(
        private RateLimitStoreInterface $store,
        private Logger $logger,
        private string $scope,
        private int $maxHits = 10,
        private int $windowSeconds = 900,
    ) {
    }

    public function __invoke(Request $request, callable $next): Response
    {
        $bucketKey = sprintf('%s:%s', $this->scope, $request->clientIp);

        try {
            $result = $this->store->consume($bucketKey, $this->maxHits, $this->windowSeconds);
        } catch (Throwable $e) {
            $this->logger->error('Falha ao consultar rate_limits', [
                'scope' => $this->scope,
                'ip' => $request->clientIp,
                'error' => $e->getMessage(),
            ]);

            if ($request->expectsJson()) {
                return Response::errorJson(
                    errorCode: 'service_unavailable',
                    message: 'Serviço temporariamente indisponível.',
                    status: 503,
                );
            }

            return Response::text('503 — Serviço temporariamente indisponível.', 503);
        }

        if (!$result['allowed']) {
            $this->logger->warning('Limite de requisições excedido', [
                'scope' => $this->scope,
                'ip' => $request->clientIp,
                'hits' => $result['hits'],
            ]);

            $headers = [
                'Retry-After' => (string) $result['retryAfter'],
                'X-RateLimit-Limit' => (string) $this->maxHits,
                'X-RateLimit-Remaining' => '0',
            ];

            if ($request->expectsJson()) {
                return Response::errorJson(
                    errorCode: 'too_many_requests',
                    message: 'Muitas tentativas. Aguarde antes de tentar novamente.',
                    status: 429,
                    headers: $headers,
                );
            }

            return Response::text(
                sprintf('429 — Muitas tentativas. Aguarde %d segundos antes de tentar novamente.', $result['retryAfter']),
                429,
                $headers,
            );
        }

        /** @var Response $response */
        $response = $next($request);

        return $response
            ->withHeader('X-RateLimit-Limit', (string) $this->maxHits)
            ->withHeader('X-RateLimit-Remaining', (string) $result['remaining']);
    }
}
