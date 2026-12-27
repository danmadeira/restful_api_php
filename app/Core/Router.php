<?php

declare(strict_types=1);

namespace App\Core;

use Closure;

final class Router
{
    /**
     * Rotas estáticas agrupadas por caminho normalizado e método HTTP.
     *
     * @var array<string, array<string, array{handler: Closure, middlewares: list<Closure>}>>
     */
    private array $staticRoutes = [];

    /**
     * Rotas dinâmicas (contendo placeholders {param}).
     *
     * @var list<array{method: string, path: string, pattern: string, paramNames: list<string>, handler: Closure, middlewares: list<Closure>}>
     */
    private array $dynamicRoutes = [];

    private ?Closure $fallbackHandler = null;

    /**
     * @param list<callable> $middlewares
     */
    public function add(string $method, string $path, callable $handler, array $middlewares = []): self
    {
        $normalizedMethod = strtoupper(trim($method));
        $normalizedPath = Request::normalizePath($path);
        $handlerClosure = Closure::fromCallable($handler);
        $middlewareClosures = array_map(
            static fn (callable $middleware): Closure => Closure::fromCallable($middleware),
            array_values($middlewares)
        );

        if (!str_contains($normalizedPath, '{')) {
            $this->staticRoutes[$normalizedPath][$normalizedMethod] = [
                'handler' => $handlerClosure,
                'middlewares' => $middlewareClosures,
            ];

            return $this;
        }

        [$pattern, $paramNames] = $this->compilePattern($normalizedPath);
        $this->dynamicRoutes[] = [
            'method' => $normalizedMethod,
            'path' => $normalizedPath,
            'pattern' => $pattern,
            'paramNames' => $paramNames,
            'handler' => $handlerClosure,
            'middlewares' => $middlewareClosures,
        ];

        return $this;
    }

    /**
     * @param list<callable> $middlewares
     */
    public function get(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('GET', $path, $handler, $middlewares);
    }

    /**
     * @param list<callable> $middlewares
     */
    public function post(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('POST', $path, $handler, $middlewares);
    }

    /**
     * @param list<callable> $middlewares
     */
    public function put(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('PUT', $path, $handler, $middlewares);
    }

    /**
     * @param list<callable> $middlewares
     */
    public function patch(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('PATCH', $path, $handler, $middlewares);
    }

    /**
     * @param list<callable> $middlewares
     */
    public function delete(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('DELETE', $path, $handler, $middlewares);
    }

    /**
     * @param list<callable> $middlewares
     */
    public function options(string $path, callable $handler, array $middlewares = []): self
    {
        return $this->add('OPTIONS', $path, $handler, $middlewares);
    }

    public function setFallback(callable $handler): self
    {
        $this->fallbackHandler = Closure::fromCallable($handler);

        return $this;
    }

    public function dispatch(Request $request): Response
    {
        $path = $request->path;
        $method = $request->method;
        $allowedMethods = [];

        // 1. Precedência absoluta para rotas estáticas (se o caminho existe como estático, não cai em {param})
        if (isset($this->staticRoutes[$path])) {
            $methodsMap = $this->staticRoutes[$path];
            if (isset($methodsMap[$method])) {
                return $this->runPipeline(
                    $request,
                    [],
                    $methodsMap[$method]['handler'],
                    $methodsMap[$method]['middlewares']
                );
            }

            return $this->buildMethodNotAllowedResponse($request, array_keys($methodsMap));
        }

        // 2. Correspondência para rotas dinâmicas ({param})
        foreach ($this->dynamicRoutes as $route) {
            if (preg_match($route['pattern'], $path, $matches) !== 1) {
                continue;
            }

            if ($route['method'] === $method) {
                $params = [];
                foreach ($route['paramNames'] as $index => $paramName) {
                    $params[$paramName] = rawurldecode((string) ($matches[$index + 1] ?? ''));
                }

                return $this->runPipeline(
                    $request,
                    $params,
                    $route['handler'],
                    $route['middlewares']
                );
            }

            $allowedMethods[] = $route['method'];
        }

        if ($allowedMethods !== []) {
            return $this->buildMethodNotAllowedResponse($request, $allowedMethods);
        }

        if ($this->fallbackHandler !== null) {
            $fallbackResponse = ($this->fallbackHandler)($request);
            if ($fallbackResponse instanceof Response) {
                return $fallbackResponse;
            }
        }

        if ($request->expectsJson()) {
            return Response::errorJson(
                errorCode: 'not_found',
                message: 'Recurso não encontrado.',
                status: 404,
            );
        }

        return Response::text('404 — Página não encontrada.', 404);
    }

    /**
     * @param array<string, string> $params
     * @param list<Closure> $middlewares
     */
    private function runPipeline(Request $request, array $params, Closure $handler, array $middlewares): Response
    {
        $next = static fn (Request $currentRequest): Response => $handler($currentRequest, $params);

        for ($i = count($middlewares) - 1; $i >= 0; $i--) {
            $middleware = $middlewares[$i];
            $currentNext = $next;
            $next = static fn (Request $currentRequest): Response => $middleware($currentRequest, $currentNext);
        }

        return $next($request);
    }

    /**
     * @param list<string> $allowedMethods
     */
    private function buildMethodNotAllowedResponse(Request $request, array $allowedMethods): Response
    {
        $uniqueAllowed = array_values(array_unique($allowedMethods));
        sort($uniqueAllowed);
        $allowHeader = implode(', ', $uniqueAllowed);

        if ($request->expectsJson()) {
            return Response::errorJson(
                errorCode: 'method_not_allowed',
                message: 'Método HTTP não permitido para este recurso.',
                status: 405,
                headers: ['Allow' => $allowHeader],
            );
        }

        return Response::text(
            content: '405 — Método HTTP não permitido.',
            status: 405,
            headers: ['Allow' => $allowHeader],
        );
    }

    /**
     * @return array{0: string, 1: list<string>}
     */
    private function compilePattern(string $normalizedPath): array
    {
        $paramNames = [];
        $segments = explode('/', $normalizedPath);
        $regexSegments = [];

        foreach ($segments as $segment) {
            if (preg_match('/^\{([a-zA-Z_][a-zA-Z0-9_]*)\}$/', $segment, $matches) === 1) {
                $paramNames[] = $matches[1];
                $regexSegments[] = '([^/]+)';
            } else {
                $regexSegments[] = preg_quote($segment, '#');
            }
        }

        return ['#^' . implode('/', $regexSegments) . '$#', $paramNames];
    }
}
