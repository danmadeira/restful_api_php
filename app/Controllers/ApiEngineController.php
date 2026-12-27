<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Core\Request;
use App\Core\Response;
use App\Middleware\RateLimitMiddleware;
use App\Services\ApiEngineService;

final readonly class ApiEngineController
{
    public function __construct(
        private ApiEngineService $engineService,
        private ?RateLimitMiddleware $rateLimitMiddleware = null,
    ) {
    }

    public function handle(Request $request): ?Response
    {
        if (!str_starts_with($request->path, '/api/')) {
            return null;
        }

        if ($this->rateLimitMiddleware !== null && $request->method !== 'OPTIONS') {
            $response = ($this->rateLimitMiddleware)(
                $request,
                fn (Request $req): Response => $this->engineService->handle($req)
            );

            return $this->engineService->applyCorsHeaders($response);
        }

        return $this->engineService->handle($request);
    }
}
