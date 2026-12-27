<?php

declare(strict_types=1);

namespace App\Core;

use RuntimeException;

final class EnvLoader
{
    /**
     * Carrega e faz parse seguro de um arquivo .env sem modificar superglobais.
     *
     * @return array<string, string>
     */
    public function load(string $filePath): array
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            throw new RuntimeException('Arquivo .env não encontrado ou sem permissão de leitura.');
        }

        $lines = file($filePath, FILE_IGNORE_NEW_LINES);
        if ($lines === false) {
            throw new RuntimeException('Falha ao ler o arquivo .env.');
        }

        $variables = [];

        foreach ($lines as $lineNumber => $rawLine) {
            if ($lineNumber === 0 && str_starts_with($rawLine, "\xEF\xBB\xBF")) {
                $rawLine = substr($rawLine, 3);
            }

            $line = trim($rawLine);

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            if (str_starts_with($line, 'export ')) {
                $line = trim(substr($line, 7));
            }

            $equalsPos = strpos($line, '=');
            if ($equalsPos === false) {
                throw new RuntimeException(
                    sprintf('Linha inválida no arquivo .env (linha %d).', $lineNumber + 1)
                );
            }

            $key = trim(substr($line, 0, $equalsPos));
            if (preg_match('/^[A-Z][A-Z0-9_]*$/', $key) !== 1) {
                throw new RuntimeException(
                    sprintf('Nome de variável inválido no arquivo .env (linha %d).', $lineNumber + 1)
                );
            }

            $rawValue = trim(substr($line, $equalsPos + 1));
            $variables[$key] = $this->parseValue($rawValue);
        }

        return $variables;
    }

    /**
     * Carrega o arquivo .env caso exista; caso contrário retorna array vazio.
     *
     * @return array<string, string>
     */
    public function loadIfExists(string $filePath): array
    {
        if (!is_file($filePath) || !is_readable($filePath)) {
            return [];
        }

        return $this->load($filePath);
    }

    /**
     * Verifica quais chaves obrigatórias estão ausentes ou vazias.
     *
     * @param array<string, string> $env
     * @param list<string> $requiredKeys
     * @return list<string>
     */
    public function missingRequiredKeys(array $env, array $requiredKeys): array
    {
        $missing = [];

        foreach ($requiredKeys as $key) {
            if (!array_key_exists($key, $env) || trim($env[$key]) === '') {
                $missing[] = $key;
            }
        }

        return $missing;
    }

    private function parseValue(string $rawValue): string
    {
        if ($rawValue === '') {
            return '';
        }

        $firstChar = $rawValue[0];
        if ($firstChar === '"' || $firstChar === "'") {
            $length = strlen($rawValue);
            if ($length >= 2 && $rawValue[$length - 1] === $firstChar) {
                $unquoted = substr($rawValue, 1, -1);

                if ($firstChar === '"') {
                    return str_replace(
                        ['\\n', '\\r', '\\t', '\\"', '\\\\'],
                        ["\n", "\r", "\t", '"', '\\'],
                        $unquoted
                    );
                }

                return $unquoted;
            }
        }

        // Remove comentário inline apenas para valores sem aspas precedidos por espaço
        $commentPos = strpos($rawValue, ' #');
        if ($commentPos !== false) {
            $rawValue = rtrim(substr($rawValue, 0, $commentPos));
        }

        return $rawValue;
    }
}
