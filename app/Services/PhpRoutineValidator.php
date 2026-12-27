<?php

declare(strict_types=1);

namespace App\Services;

use ParseError;

final readonly class PhpRoutineValidator
{
    /** @var list<string> */
    public const array DEFAULT_BLOCKED_FUNCTIONS = [
        'exec',
        'shell_exec',
        'system',
        'passthru',
        'proc_open',
        'popen',
        'pcntl_exec',
        'eval',
        'dl',
    ];

    /** @var list<string> */
    private array $blockedFunctions;

    /**
     * @param list<string> $blockedFunctions
     */
    public function __construct(array $blockedFunctions = self::DEFAULT_BLOCKED_FUNCTIONS)
    {
        $normalized = [];
        foreach ($blockedFunctions as $fn) {
            $clean = strtolower(trim($fn));
            if ($clean !== '') {
                $normalized[] = $clean;
            }
        }

        $this->blockedFunctions = array_values(array_unique($normalized));
    }

    /**
     * Valida sintaxe, abertura <?php, ausência de null bytes e política de funções bloqueadas.
     *
     * @return array{valid: bool, errors: list<string>}
     */
    public function validate(string $sourceCode): array
    {
        $errors = [];

        if (str_contains($sourceCode, "\0")) {
            return ['valid' => false, 'errors' => ['O código PHP contém bytes nulos inválidos.']];
        }

        $trimmed = ltrim($sourceCode);
        if (str_starts_with($trimmed, "\xEF\xBB\xBF")) {
            $trimmed = ltrim(substr($trimmed, 3));
        }

        if ($trimmed === '') {
            return ['valid' => false, 'errors' => ['O código PHP da rotina não pode estar vazio.']];
        }

        if (!str_starts_with($trimmed, '<?php')) {
            return ['valid' => false, 'errors' => ['A rotina deve iniciar obrigatoriamente com a tag de abertura <?php.']];
        }

        try {
            $tokens = token_get_all($trimmed, TOKEN_PARSE);
        } catch (ParseError $e) {
            return [
                'valid' => false,
                'errors' => [sprintf('Erro de sintaxe PHP na linha %d: %s', $e->getLine(), $e->getMessage())],
            ];
        }

        $nonTriviaTokens = [];
        foreach ($tokens as $token) {
            if (is_array($token) && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $nonTriviaTokens[] = $token;
        }

        $count = count($nonTriviaTokens);
        for ($i = 0; $i < $count; $i++) {
            $token = $nonTriviaTokens[$i];

            if ($token === '`') {
                $errors[] = 'O operador de execução de shell via crases (`...`) é bloqueado pela política de segurança.';
                break;
            }

            if (!is_array($token)) {
                continue;
            }

            [$tokenId, $tokenText, $line] = $token;

            if ($tokenId === T_INLINE_HTML && trim($tokenText) !== '') {
                $errors[] = sprintf('HTML solto fora de <?php não é permitido em rotinas PHP (linha %d).', $line);
                break;
            }

            if ($tokenId === T_OPEN_TAG_WITH_ECHO) {
                $errors[] = sprintf('A tag curta de saída <?= não é permitida em rotinas PHP (linha %d).', $line);
                break;
            }

            if ($tokenId === T_EVAL && in_array('eval', $this->blockedFunctions, true)) {
                $errors[] = sprintf('A função/construto "eval" é bloqueada pela política de segurança (linha %d).', $line);
                break;
            }

            // Bloqueia importação/alias de funções proibidas via `use function exec as run;`, `use function \{exec};` ou `use \{function exec as run};`
            if ($tokenId === T_USE) {
                $j = $i + 1;
                $isUseFunctionBlock = is_array($nonTriviaTokens[$j] ?? null) && $nonTriviaTokens[$j][0] === T_FUNCTION;
                if ($isUseFunctionBlock) {
                    $j++;
                }

                $inGroupBraces = false;
                $itemIsFunction = $isUseFunctionBlock;

                while ($j < $count && $nonTriviaTokens[$j] !== ';') {
                    $importTok = $nonTriviaTokens[$j];

                    if ($importTok === '{') {
                        $inGroupBraces = true;
                        $itemIsFunction = $isUseFunctionBlock;
                        $j++;
                        continue;
                    }

                    if ($importTok === '}') {
                        $inGroupBraces = false;
                        $j++;
                        continue;
                    }

                    if ($importTok === ',') {
                        $itemIsFunction = $isUseFunctionBlock;
                        $j++;
                        continue;
                    }

                    if (is_array($importTok) && $importTok[0] === T_FUNCTION && $inGroupBraces) {
                        $itemIsFunction = true;
                        $j++;
                        continue;
                    }

                    if (
                        $itemIsFunction
                        && is_array($importTok)
                        && in_array($importTok[0], [T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED], true)
                    ) {
                        $prevImport = $nonTriviaTokens[$j - 1] ?? null;
                        if (!(is_array($prevImport) && $prevImport[0] === T_AS)) {
                            $rawImport = strtolower(ltrim($importTok[1], '\\'));
                            $parts = explode('\\', $rawImport);
                            $shortName = end($parts);
                            if (in_array($shortName, $this->blockedFunctions, true)) {
                                $errors[] = sprintf(
                                    'A importação da função "%s" via "use function" é bloqueada pela política de segurança (linha %d).',
                                    $shortName,
                                    $importTok[2]
                                );
                                break 2;
                            }
                        }
                    }

                    $j++;
                }
            }

            if ($tokenId === T_STRING || $tokenId === T_NAME_FULLY_QUALIFIED) {
                $nextToken = $nonTriviaTokens[$i + 1] ?? null;
                if ($nextToken !== '(') {
                    continue;
                }

                $prevToken = $i > 0 ? $nonTriviaTokens[$i - 1] : null;
                if (
                    is_array($prevToken)
                    && in_array(
                        $prevToken[0],
                        [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION],
                        true
                    )
                ) {
                    continue;
                }

                $fnName = strtolower(ltrim($tokenText, '\\'));
                if (in_array($fnName, $this->blockedFunctions, true)) {
                    $errors[] = sprintf(
                        'A chamada à função "%s()" é bloqueada pela política de segurança (linha %d).',
                        $fnName,
                        $line
                    );
                    break;
                }
            }
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
        ];
    }
}
