<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Models\ApiEndpointMethod;
use App\Models\ApiRoutine;
use Closure;
use PDO;
use Throwable;

final readonly class EndpointExecutor
{
    public function __construct(
        private UploadService $uploadService,
        private PhpRoutineValidator $validator,
        private Logger $logger,
        private int $timeoutSeconds = 15,
        private bool $exposeDebugErrors = false,
    ) {
    }

    /**
     * Executa uma rotina PHP em uma Closure estática isolada (sem acesso a $this).
     *
     * @param array<string, string> $params
     * @param ?array<string, mixed> $auth
     */
    public function execute(
        ApiEndpointMethod $method,
        ApiRoutine $routine,
        Request $request,
        array $params,
        ?PDO $db,
        ?array $auth,
    ): Response {
        $resolvedPath = $this->resolveOrMaterializeScriptPath($method, $routine);
        if ($resolvedPath === null) {
            $this->logger->error('Script da rotina ausente ou fora de storage/scripts/', [
                'method_id' => $method->id,
                'routine_id' => $routine->id,
                'script_path' => $routine->scriptPath,
            ]);

            return Response::errorJson(
                errorCode: 'routine_unavailable',
                message: 'A rotina vinculada a este endpoint não pôde ser carregada com segurança.',
                status: 500,
            );
        }

        // Revalidação em runtime: garante que alterações na política blocked_php_functions
        // em /admin/settings tenham efeito imediato sobre scripts já existentes em disco.
        $diskContent = @file_get_contents($resolvedPath);
        if ($diskContent === false || !$this->validator->validate($diskContent)['valid']) {
            $this->logger->warning('Execução de rotina bloqueada pela política atual de segurança', [
                'method_id' => $method->id,
                'routine_id' => $routine->id,
                'script_path' => $routine->scriptPath,
            ]);

            return Response::errorJson(
                errorCode: 'routine_blocked_by_policy',
                message: 'A rotina vinculada a este endpoint foi bloqueada pela política de segurança vigente.',
                status: 403,
            );
        }

        if ($this->timeoutSeconds > 0 && function_exists('set_time_limit')) {
            @set_time_limit($this->timeoutSeconds);
        }

        $runner = $this->buildIsolatedClosure($resolvedPath);
        $baseResponse = new Response(200);
        $bufferLevelBefore = ob_get_level();
        ob_start();

        try {
            $result = $runner($request, $baseResponse, $params, $db, $auth);
        } catch (Throwable $e) {
            $this->cleanBuffers($bufferLevelBefore);

            $this->logger->error('Erro durante execução de rotina de endpoint', [
                'method_id' => $method->id,
                'routine_id' => $routine->id,
                'exception' => $e::class,
                'message' => $e->getMessage(),
                'line' => $e->getLine(),
            ]);

            $errorMessage = $this->exposeDebugErrors
                ? sprintf('Erro na rotina (%s): %s', $e::class, $e->getMessage())
                : 'Erro interno ao executar a rotina deste endpoint.';

            return Response::errorJson('routine_execution_error', $errorMessage, 500);
        }

        $this->cleanBuffers($bufferLevelBefore);

        if ($result instanceof Response) {
            return $result;
        }

        if (is_array($result)) {
            return Response::json($result, 200);
        }

        if ($result === null) {
            return Response::noContent();
        }

        return Response::json(['data' => $result], 200);
    }

    private function resolveOrMaterializeScriptPath(ApiEndpointMethod $method, ApiRoutine $routine): ?string
    {
        if ($routine->scriptPath !== null && $routine->scriptPath !== '') {
            $existing = $this->uploadService->resolveSafeScriptPath($routine->scriptPath);
            if ($existing !== null) {
                return $existing;
            }
        }

        // Regeração automática para rotinas inline_code caso o arquivo não exista em disco (ex.: novo deploy)
        if ($method->routineType === 'inline_code' && $routine->sourceCode !== null && $routine->sourceCode !== '') {
            $validation = $this->validator->validate($routine->sourceCode);
            if (!$validation['valid']) {
                return null;
            }

            $relative = $this->uploadService->writeManagedInlineScript(
                methodId: $method->id,
                version: $routine->version,
                sourceCode: $routine->sourceCode,
            );

            if ($relative !== null) {
                return $this->uploadService->resolveSafeScriptPath($relative);
            }
        }

        return null;
    }

    /**
     * Constrói uma Closure estática (sem $this) expondo exclusivamente o contrato da rotina.
     *
     * @return Closure(Request, Response, array<string, string>, ?PDO, ?array<string, mixed>): mixed
     */
    private function buildIsolatedClosure(string $scriptFilePath): Closure
    {
        return static function (
            Request $request,
            Response $response,
            array $params,
            ?PDO $db,
            ?array $auth,
        ) use ($scriptFilePath): mixed {
            return include $scriptFilePath;
        };
    }

    private function cleanBuffers(int $targetLevel): void
    {
        while (ob_get_level() > $targetLevel) {
            ob_end_clean();
        }
    }
}
