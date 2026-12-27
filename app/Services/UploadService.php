<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Security;
use finfo;

final readonly class UploadService
{
    /** @var list<string> */
    public const array ALLOWED_MIME_TYPES = [
        'text/x-php',
        'text/plain',
        'application/x-httpd-php',
    ];

    private string $scriptsDir;

    public function __construct(
        string $scriptsDir,
        private PhpRoutineValidator $validator,
        private Security $security,
        private int $maxUploadKb = 512,
    ) {
        $this->scriptsDir = rtrim($scriptsDir, '/\\');
    }

    /**
     * Valida e armazena um script .php enviado via $_FILES fora de public_html/ (em storage/scripts/).
     *
     * @param array<string, mixed> $fileEntry Entrada individual de $_FILES
     * @return array{success: bool, errors: list<string>, scriptPath: ?string, sourceCode: ?string}
     */
    public function storeUploadedScript(array $fileEntry, int $methodId, int $version): array
    {
        $uploadError = (int) ($fileEntry['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($uploadError !== UPLOAD_ERR_OK) {
            return [
                'success' => false,
                'errors' => [$this->describeUploadError($uploadError)],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        $originalName = is_string($fileEntry['name'] ?? null) ? $fileEntry['name'] : '';
        $tmpPath = is_string($fileEntry['tmp_name'] ?? null) ? $fileEntry['tmp_name'] : '';
        $sizeBytes = (int) ($fileEntry['size'] ?? 0);

        if ($originalName === '' || str_contains($originalName, "\0")) {
            return ['success' => false, 'errors' => ['Nome de arquivo inválido.'], 'scriptPath' => null, 'sourceCode' => null];
        }

        $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
        if ($extension !== 'php') {
            return [
                'success' => false,
                'errors' => ['Apenas arquivos com extensão .php são permitidos.'],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        $maxBytes = max(1, $this->maxUploadKb) * 1024;
        if ($sizeBytes <= 0 || $sizeBytes > $maxBytes) {
            return [
                'success' => false,
                'errors' => [sprintf('O arquivo deve ter entre 1 byte e %d KB.', $this->maxUploadKb)],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        if (
            $tmpPath === ''
            || !is_file($tmpPath)
            || !is_readable($tmpPath)
            || (PHP_SAPI !== 'cli' && !is_uploaded_file($tmpPath))
        ) {
            return [
                'success' => false,
                'errors' => ['Arquivo temporário de upload inválido ou inacessível.'],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $detectedMime = $finfo->file($tmpPath);
        if (!is_string($detectedMime) || !in_array($detectedMime, self::ALLOWED_MIME_TYPES, true)) {
            return [
                'success' => false,
                'errors' => [sprintf('MIME type não permitido para script PHP (%s).', is_string($detectedMime) ? $detectedMime : 'desconhecido')],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        $content = file_get_contents($tmpPath);
        if ($content === false) {
            return ['success' => false, 'errors' => ['Falha ao ler o conteúdo do script enviado.'], 'scriptPath' => null, 'sourceCode' => null];
        }

        if (strlen($content) > $maxBytes) {
            return [
                'success' => false,
                'errors' => [sprintf('O conteúdo excede o limite de %d KB.', $this->maxUploadKb)],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        $validation = $this->validator->validate($content);
        if (!$validation['valid']) {
            return [
                'success' => false,
                'errors' => $validation['errors'],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }

        $relativeName = sprintf('upload_m%d_v%d_%s.php', $methodId, $version, bin2hex(random_bytes(8)));
        $savedPath = $this->writeSafeScriptFile($relativeName, $content);
        if ($savedPath === null) {
            return [
                'success' => false,
                'errors' => ['Falha ao gravar o script em storage/scripts/. Verifique permissões de escrita.'],
                'scriptPath' => null,
                'sourceCode' => null,
            ];
        }

        return [
            'success' => true,
            'errors' => [],
            'scriptPath' => $relativeName,
            'sourceCode' => $content,
        ];
    }

    /**
     * Grava ou materializa uma rotina inline em arquivo seguro dentro de storage/scripts/.
     */
    public function writeManagedInlineScript(int $methodId, int $version, string $sourceCode): ?string
    {
        $relativeName = sprintf('inline_m%d_v%d.php', $methodId, $version);

        return $this->writeSafeScriptFile($relativeName, $sourceCode) !== null ? $relativeName : null;
    }

    public function resolveSafeScriptPath(string $relativeScriptPath): ?string
    {
        $cleanName = basename($relativeScriptPath);
        if (
            $cleanName === ''
            || $cleanName !== $relativeScriptPath
            || preg_match('/^[a-zA-Z0-9._-]+\.php$/', $cleanName) !== 1
        ) {
            return null;
        }

        $fullPath = $this->scriptsDir . DIRECTORY_SEPARATOR . $cleanName;
        if (!is_file($fullPath)) {
            return null;
        }

        if (!$this->security->isPathWithinDirectory($fullPath, $this->scriptsDir)) {
            return null;
        }

        return realpath($fullPath) ?: null;
    }

    private function writeSafeScriptFile(string $fileName, string $content): ?string
    {
        if (preg_match('/^[a-zA-Z0-9._-]+\.php$/', $fileName) !== 1) {
            return null;
        }

        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }

        if (!is_dir($this->scriptsDir) && !mkdir($this->scriptsDir, 0750, true) && !is_dir($this->scriptsDir)) {
            return null;
        }

        $fullPath = $this->scriptsDir . DIRECTORY_SEPARATOR . $fileName;
        if (file_put_contents($fullPath, $content, LOCK_EX) === false) {
            return null;
        }

        @chmod($fullPath, 0640);

        if (!$this->security->isPathWithinDirectory($fullPath, $this->scriptsDir)) {
            @unlink($fullPath);
            return null;
        }

        return $fullPath;
    }

    private function describeUploadError(int $code): string
    {
        return match ($code) {
            UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'O arquivo enviado excede o tamanho máximo permitido.',
            UPLOAD_ERR_PARTIAL => 'O upload do arquivo foi interrompido antes de concluir.',
            UPLOAD_ERR_NO_FILE => 'Nenhum arquivo .php foi selecionado para upload.',
            default => 'Falha interna ao receber o arquivo enviado.',
        };
    }
}
