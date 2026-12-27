<?php

declare(strict_types=1);

/**
 * Executor consolidado de verificação do PHP RESTful API Builder:
 * 1) Checagem de sintaxe (`php -l`) em todos os arquivos .php do projeto
 * 2) Auditoria das Hard Constraints (strict_types, zero HTML fora de <?php, zero global em app/, zero JS/CSS inline nas Views)
 * 3) Execução sequencial de todas as suítes de testes CLI (Ciclos 1 a 8)
 */

$basePath = dirname(__DIR__);

$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($basePath));
$phpFiles = [];
foreach ($iterator as $file) {
    if (!$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }
    $fullPath = $file->getPathname();
    if (str_contains($fullPath, DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR)) {
        continue;
    }
    $phpFiles[] = $fullPath;
}
sort($phpFiles);

$lintErrors = 0;
$constraintViolations = [];

foreach ($phpFiles as $file) {
    $relative = ltrim(substr($file, strlen($basePath)), '/\\');
    $output = [];
    $exitCode = 0;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file) . ' 2>&1', $output, $exitCode);
    if ($exitCode !== 0) {
        $lintErrors++;
        echo "[LINT FAIL] {$relative}: " . implode(' ', $output) . "\n";
    }

    $code = (string) file_get_contents($file);
    if (!str_contains($code, 'declare(strict_types=1);')) {
        $constraintViolations[] = "Ausência de declare(strict_types=1): {$relative}";
    }

    $tokens = token_get_all($code);
    foreach ($tokens as $tok) {
        if (is_array($tok) && $tok[0] === T_INLINE_HTML && trim($tok[1]) !== '') {
            $constraintViolations[] = "HTML solto fora de <?php em {$relative} (linha {$tok[2]})";
        }
        if (str_starts_with($relative, 'app/') && is_array($tok) && $tok[0] === T_GLOBAL) {
            $constraintViolations[] = "Uso proibido de global em {$relative} (linha {$tok[2]})";
        }
    }

    if (str_starts_with($relative, 'app/Views/')) {
        if (preg_match('/\b(onclick|onsubmit|onchange|oninput|style)\s*=/i', $code) === 1) {
            $constraintViolations[] = "Atributo JS/CSS inline encontrado em View: {$relative}";
        }
        if (preg_match('/<script\b(?![^>]*\bsrc=)/i', $code) === 1) {
            $constraintViolations[] = "Bloco <script> inline encontrado em View: {$relative}";
        }
    }
}

echo sprintf(
    "=== Auditoria Estática ===\nArquivos PHP: %d | Erros php -l: %d | Violações Hard Constraints: %d\n",
    count($phpFiles),
    $lintErrors,
    count($constraintViolations)
);

foreach ($constraintViolations as $violation) {
    echo "  - {$violation}\n";
}

if ($lintErrors > 0 || $constraintViolations !== []) {
    exit(1);
}

$suites = [
    'Ciclo 1 (Core)' => 'tests/run_core_tests.php',
    'Ciclo 2 (Layout, Install & Auth)' => 'tests/run_cycle2_tests.php',
    'Ciclo 3 (Dashboard & Users)' => 'tests/run_cycle3_tests.php',
    'Ciclo 4 (API Databases)' => 'tests/run_cycle4_tests.php',
    'Ciclo 5 (OAuth2)' => 'tests/run_cycle5_tests.php',
    'Ciclo 6 (Endpoints & Engine REST)' => 'tests/run_cycle6_tests.php',
    'Ciclo 7 (Logs, Settings, SQL & Docs)' => 'tests/run_cycle7_tests.php',
    'Ciclo 8 (OWASP & Hardening)' => 'tests/run_cycle8_owasp_tests.php',
    'Subpath (Publicação em Subcaminho)' => 'tests/run_subpath_tests.php',
];

$totalPassed = 0;
$totalFailed = 0;
$suiteFailures = 0;

echo "\n=== Suítes de Testes CLI ===\n";
foreach ($suites as $name => $relativeScript) {
    $scriptPath = $basePath . DIRECTORY_SEPARATOR . $relativeScript;
    $out = [];
    $code = 0;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($scriptPath) . ' 2>&1', $out, $code);

    $joined = implode("\n", $out);
    $suitePass = 0;
    $suiteFail = 0;
    if (preg_match('/(\d+)\s+passaram,\s+(\d+)\s+falharam/u', $joined, $matches) === 1) {
        $suitePass = (int) $matches[1];
        $suiteFail = (int) $matches[2];
    }

    $totalPassed += $suitePass;
    $totalFailed += $suiteFail;

    $status = ($code === 0 && $suiteFail === 0) ? 'OK' : 'FALHA';
    echo sprintf("[%s] %s — %d passaram, %d falharam\n", $status, $name, $suitePass, $suiteFail);

    if ($code !== 0 || $suiteFail > 0) {
        $suiteFailures++;
        echo $joined . "\n";
    }
}

echo sprintf(
    "\n=== Resultado Consolidado ===\nTotal de testes: %d passaram, %d falharam (suítes com falha: %d)\n",
    $totalPassed,
    $totalFailed,
    $suiteFailures
);

exit(($suiteFailures > 0 || $totalFailed > 0) ? 1 : 0);
