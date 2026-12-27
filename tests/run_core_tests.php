<?php

declare(strict_types=1);

use App\Config\AppConfig;
use App\Core\Autoloader;
use App\Core\Crypto;
use App\Core\Csrf;
use App\Core\Database;
use App\Core\EnvLoader;
use App\Core\Logger;
use App\Core\Request;
use App\Core\Response;
use App\Core\Router;
use App\Core\Security;
use App\Core\Session;

$basePath = dirname(__DIR__);
require_once $basePath . '/app/Core/Autoloader.php';

$autoloader = new Autoloader($basePath . '/app', 'App\\');
$autoloader->register();

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $label): void
{
    global $passed, $failed;

    if ($condition) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

function assertSame(mixed $expected, mixed $actual, string $label): void
{
    assertTrue($expected === $actual, $label);
}

function assertThrows(string $expectedExceptionClass, callable $fn, string $label): void
{
    try {
        $fn();
        assertTrue(false, $label . ' (nenhuma exceção lançada)');
    } catch (Throwable $e) {
        assertTrue($e instanceof $expectedExceptionClass, $label);
    }
}

// 1. Autoloader
assertTrue($autoloader->loadClass(AppConfig::class), 'Autoloader carrega App\\Config\\AppConfig');
assertTrue(!$autoloader->loadClass('Other\\Namespace\\Missing'), 'Autoloader ignora namespace externo');

// 2. EnvLoader
$tmpEnv = sys_get_temp_dir() . '/api_builder_test_' . bin2hex(random_bytes(6)) . '.env';
file_put_contents(
    $tmpEnv,
    "\xEF\xBB\xBF# Comentário\n"
    . "APP_ENV=testing # inline\n"
    . "export APP_DEBUG=true\n"
    . "DB_PASS=\"s3cr#t\\nval\"\n"
    . "SINGLE='literal # keep'\n"
    . "EMPTY_VAL=\n"
);

$envLoader = new EnvLoader();
$parsedEnv = $envLoader->load($tmpEnv);
@unlink($tmpEnv);

assertSame('testing', $parsedEnv['APP_ENV'] ?? null, 'EnvLoader remove comentário inline em valor sem aspas');
assertSame('true', $parsedEnv['APP_DEBUG'] ?? null, 'EnvLoader suporta prefixo export');
assertSame("s3cr#t\nval", $parsedEnv['DB_PASS'] ?? null, 'EnvLoader interpreta escapes em aspas duplas');
assertSame('literal # keep', $parsedEnv['SINGLE'] ?? null, 'EnvLoader preserva # dentro de aspas simples');
assertSame('', $parsedEnv['EMPTY_VAL'] ?? null, 'EnvLoader aceita valor vazio');
assertSame(
    ['APP_ENCRYPTION_KEY', 'EMPTY_VAL'],
    $envLoader->missingRequiredKeys($parsedEnv, ['APP_ENV', 'APP_ENCRYPTION_KEY', 'EMPTY_VAL']),
    'EnvLoader identifica chaves obrigatórias ausentes ou vazias'
);

// 3. AppConfig
$validHexKey = Crypto::generateHexKey();
$config = AppConfig::fromEnv([
    'APP_ENV' => 'production',
    'APP_DEBUG' => 'false',
    'APP_URL' => 'https://api.example.com/',
    'APP_ENCRYPTION_KEY' => $validHexKey,
    'DB_PORT' => '3307',
    'TRUSTED_PROXIES' => '10.0.0.1, 10.0.0.2',
], $basePath);

assertTrue($config->isProduction(), 'AppConfig identifica ambiente production');
assertTrue($config->hasValidEncryptionKey(), 'AppConfig valida chave hex de 64 caracteres');
assertSame(3307, $config->dbPort, 'AppConfig converte DB_PORT para inteiro');
assertSame(['10.0.0.1', '10.0.0.2'], $config->trustedProxies, 'AppConfig faz parse de TRUSTED_PROXIES');

// 4. Crypto (AES-256-GCM)
assertThrows(InvalidArgumentException::class, static fn () => new Crypto('chave-curta'), 'Crypto rejeita chave inválida');
$crypto = new Crypto($validHexKey);
$cipher1 = $crypto->encrypt('senha-super-secreta-db');
$cipher2 = $crypto->encrypt('senha-super-secreta-db');
assertTrue($cipher1 !== $cipher2, 'Crypto gera IV aleatório diferente a cada cifragem');
assertSame('senha-super-secreta-db', $crypto->decrypt($cipher1), 'Crypto descriptografa corretamente');
assertSame('', $crypto->decrypt($crypto->encrypt('')), 'Crypto criptografa e descriptografa string vazia');

$tamperedRaw = base64_decode($cipher1, true);
assertTrue(is_string($tamperedRaw), 'Crypto produz payload Base64 válido');
$tamperedRaw[strlen($tamperedRaw) - 1] = chr(ord($tamperedRaw[strlen($tamperedRaw) - 1]) ^ 0xFF);
$tamperedEncoded = base64_encode($tamperedRaw);
assertThrows(RuntimeException::class, static fn () => $crypto->decrypt($tamperedEncoded), 'Crypto detecta adulteração (GCM tag)');

// 5. Session & Csrf
$session = new Session(idleTimeoutSeconds: 1800, useNativeSession: false);
$session->start(false);
$session->set('user_id', 42);
assertSame(42, $session->get('user_id'), 'Session armazena e recupera valores');
$session->flash('success', 'Salvo com sucesso');
assertSame('Salvo com sucesso', $session->getFlash('success'), 'Session retorna flash message uma vez');
assertSame(null, $session->getFlash('success'), 'Session remove flash message após leitura');

$csrf = new Csrf($session);
$token = $csrf->getToken();
assertSame(64, strlen($token), 'Csrf gera token hex de 64 caracteres');
assertTrue($csrf->validate($token), 'Csrf valida token correto');
assertTrue(!$csrf->validate(str_repeat('a', 64)), 'Csrf rejeita token incorreto');

$reqWithBodyCsrf = Request::create('POST', '/admin/users', bodyParams: ['_csrf_token' => $token]);
$reqWithHeaderCsrf = Request::create('DELETE', '/admin/users/5', headers: ['X-CSRF-Token' => $token]);
$reqWithoutCsrf = Request::create('POST', '/admin/users');
assertTrue($csrf->validateRequest($reqWithBodyCsrf), 'Csrf valida token via campo _csrf_token');
assertTrue($csrf->validateRequest($reqWithHeaderCsrf), 'Csrf valida token via header X-CSRF-Token');
assertTrue(!$csrf->validateRequest($reqWithoutCsrf), 'Csrf rejeita requisição sem token');

// 6. Security
$security = new Security();
assertSame(
    '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
    $security->escape('<script>alert("x")</script>'),
    'Security::escape sanitiza HTML contra XSS'
);
$httpHeaders = $security->buildHeaders(isHttps: false);
assertTrue(!str_contains($httpHeaders['Content-Security-Policy'], 'unsafe-inline'), 'CSP não contém unsafe-inline');
assertTrue(!isset($httpHeaders['Strict-Transport-Security']), 'HSTS omitido em HTTP');
$httpsHeaders = $security->buildHeaders(isHttps: true);
assertTrue(isset($httpsHeaders['Strict-Transport-Security']), 'HSTS presente em HTTPS');
assertTrue($security->isValidSqlIdentifier('api_clients_2026'), 'Security valida identificador SQL válido');
assertTrue(!$security->isValidSqlIdentifier('db; DROP TABLE users;'), 'Security bloqueia identificador SQL malicioso');
assertTrue(
    $security->isPathWithinDirectory($basePath . '/storage/scripts/.gitkeep', $basePath . '/storage/scripts'),
    'Security valida arquivo dentro de storage/scripts'
);
assertTrue(
    !$security->isPathWithinDirectory($basePath . '/storage/scripts/../../AGENTS.md', $basePath . '/storage/scripts'),
    'Security bloqueia path traversal fora de storage/scripts'
);

// 7. Request (IP spoofing, proxies, _method, JSON, Bearer)
$spoofedReq = Request::create(
    method: 'POST',
    uri: '/api/v1/items///?page=2',
    headers: [
        'Content-Type' => 'application/json',
        'Authorization' => 'Bearer tok_123456',
        'X-Forwarded-For' => '198.51.100.7',
        'X-Forwarded-Proto' => 'https',
    ],
    rawBody: '{"name":"Produto"}',
    remoteAddr: '203.0.113.10',
    isHttps: false,
    trustedProxies: [],
);
assertSame('/api/v1/items', $spoofedReq->path, 'Request normaliza barras duplicadas e barra final');
assertSame('203.0.113.10', $spoofedReq->clientIp, 'Request ignora X-Forwarded-For sem TRUSTED_PROXIES');
assertTrue(!$spoofedReq->isHttps, 'Request ignora X-Forwarded-Proto sem TRUSTED_PROXIES');
assertSame('tok_123456', $spoofedReq->bearerToken(), 'Request extrai Bearer token corretamente');
assertSame('Produto', $spoofedReq->input('name'), 'Request faz parse de corpo JSON');

$trustedProxyReq = Request::create(
    method: 'POST',
    uri: '/admin/users/10',
    bodyParams: ['_method' => 'DELETE'],
    headers: [
        'X-Forwarded-For' => '198.51.100.7, 10.0.0.1',
        'X-Forwarded-Proto' => 'https',
    ],
    remoteAddr: '10.0.0.1',
    isHttps: false,
    trustedProxies: ['10.0.0.1'],
);
assertSame('198.51.100.7', $trustedProxyReq->clientIp, 'Request confia em X-Forwarded-For quando proxy está em TRUSTED_PROXIES');
assertTrue($trustedProxyReq->isHttps, 'Request confia em X-Forwarded-Proto quando proxy está em TRUSTED_PROXIES');
assertSame('DELETE', $trustedProxyReq->method, 'Request aplica _method override em POST do painel');

$apiOverrideAttempt = Request::create(
    method: 'POST',
    uri: '/api/v1/webhook',
    headers: ['Content-Type' => 'application/json'],
    rawBody: '{"_method":"DELETE"}',
);
assertSame('POST', $apiOverrideAttempt->method, 'Request ignora _method em rotas /api/ e payloads JSON');

$invalidJsonReq = Request::create(
    method: 'POST',
    uri: '/api/v1/items',
    headers: ['Content-Type' => 'application/json'],
    rawBody: '{"broken":',
);
assertTrue($invalidJsonReq->hasInvalidJson, 'Request sinaliza JSON malformado via hasInvalidJson');

// 8. Response
$errResp = Response::errorJson('unauthorized', 'Token inválido.', 401);
assertSame(401, $errResp->statusCode(), 'Response::errorJson define status HTTP');
assertSame(
    '{"error":"unauthorized","message":"Token inválido.","status":401}',
    $errResp->body(),
    'Response::errorJson segue envelope JSON padronizado'
);

// 9. Router (precedência estática vs dinâmica, 405 + Allow, 404, middlewares)
$router = new Router();
$router->get('/api/v1.0/users/{id}', static fn (Request $r, array $p): Response => Response::json(['type' => 'dynamic', 'id' => $p['id']]));
$router->delete('/api/v1.0/users/{id}', static fn (Request $r, array $p): Response => Response::json(['deleted' => $p['id']]));
$router->get('/api/v1.0/users/me', static fn (): Response => Response::json(['type' => 'static']));
$router->post('/api/v1.0/users/me', static fn (): Response => Response::json(['created' => true], 201), [
    static function (Request $r, callable $next): Response {
        /** @var Response $resp */
        $resp = $next($r);
        return $resp->withHeader('X-Middleware', 'executed');
    },
]);

$resStatic = $router->dispatch(Request::create('GET', '/api/v1.0/users/me'));
assertSame('{"type":"static"}', $resStatic->body(), 'Router dá precedência a rota estática sobre dinâmica');

$resDynamic = $router->dispatch(Request::create('GET', '/api/v1.0/users/42'));
assertSame('{"type":"dynamic","id":"42"}', $resDynamic->body(), 'Router extrai parâmetro dinâmico {id}');

$resDotEscape = $router->dispatch(Request::create('GET', '/api/v1X0/users/42'));
assertSame(404, $resDotEscape->statusCode(), 'Router escapa pontos literais no padrão regex');

$resMiddleware = $router->dispatch(Request::create('POST', '/api/v1.0/users/me'));
assertSame('executed', $resMiddleware->header('X-Middleware'), 'Router executa pipeline de middlewares');

$res405 = $router->dispatch(Request::create('DELETE', '/api/v1.0/users/me'));
assertSame(405, $res405->statusCode(), 'Router retorna 405 em rota estática sem cair na rota dinâmica {id}');
assertSame('GET, POST', $res405->header('Allow'), 'Router envia header Allow ordenado em 405');

// 10. Logger (redaction de dados sensíveis)
$tmpLogDir = sys_get_temp_dir() . '/api_builder_logs_' . bin2hex(random_bytes(6));
$logger = new Logger($tmpLogDir, [$validHexKey]);
$logger->error(
    'Falha com Authorization: Bearer segredo123 e chave ' . $validHexKey,
    [
        'password' => 'minha-senha-secreta',
        'db_pass' => 'db-secreto',
        'client_secret' => 'sec_abc123',
        'nested' => ['cookie' => 'sid=xyz', 'passed' => true, 'safe' => 'valor-ok'],
    ],
    'test'
);

$logFile = $tmpLogDir . '/test-' . gmdate('Y-m-d') . '.log';
$logContents = is_file($logFile) ? (string) file_get_contents($logFile) : '';
@unlink($logFile);
@rmdir($tmpLogDir);

assertTrue($logContents !== '', 'Logger grava arquivo de log no diretório configurado');
assertTrue(!str_contains($logContents, 'segredo123'), 'Logger faz redaction de Bearer token na mensagem');
assertTrue(!str_contains($logContents, $validHexKey), 'Logger faz redaction de chave literal sensível');
assertTrue(!str_contains($logContents, 'minha-senha-secreta'), 'Logger faz redaction de campo password');
assertTrue(!str_contains($logContents, 'db-secreto'), 'Logger faz redaction de campo db_pass');
assertTrue(!str_contains($logContents, 'sec_abc123'), 'Logger faz redaction de campo client_secret');
assertTrue(!str_contains($logContents, 'sid=xyz'), 'Logger faz redaction de campo cookie aninhado');
assertTrue(str_contains($logContents, '"passed":true'), 'Logger não censura chave inocente como passed');
assertTrue(str_contains($logContents, 'valor-ok'), 'Logger preserva valores não sensíveis no contexto');

// 11. Database (validações de configuração e charset sem abrir conexão real)
$incompleteConfig = AppConfig::fromEnv([], $basePath);
$database = new Database($incompleteConfig);
assertThrows(InvalidArgumentException::class, static fn () => $database->getConnection(), 'Database rejeita config incompleta');
assertThrows(
    InvalidArgumentException::class,
    static fn () => $database->createConnection('127.0.0.1', 3306, 'db', 'root', '', 'utf8;malicious'),
    'Database rejeita charset inválido'
);

echo sprintf("\nResumo: %d passaram, %d falharam.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
