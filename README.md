# PHP RESTful API Builder (`restful_api_php`)

![Versão](https://img.shields.io/badge/vers%C3%A3o-0.5-blue)
![PHP](https://img.shields.io/badge/PHP-8.4%2B-777BB4?logo=php&logoColor=white)
![MariaDB / MySQL](https://img.shields.io/badge/MariaDB%20%7C%20MySQL-10.6%2B%20%7C%208.0%2B-4479A1?logo=mysql&logoColor=white)
![Zero Frameworks](https://img.shields.io/badge/depend%C3%AAncias-PHP%20Puro%20%2F%20Zero%20Frameworks-2EA043)
![Licença](https://img.shields.io/badge/licen%C3%A7a-Apache%202.0-orange)

**PHP RESTful API Builder** é uma aplicação web completa, desenvolvida em **PHP 8.4+ puro (Vanilla PHP)**, orientada a objetos e sem frameworks ou CDNs externos, para **construir, autenticar via OAuth2, gerenciar, testar, documentar e executar APIs RESTful dinâmicas** a partir de um painel administrativo moderno e seguro.

Projetado com foco em **segurança (OWASP Top 10)**, baixo acoplamento e total controle sobre o ambiente, o sistema separa estritamente o banco de dados principal da plataforma (`API_BUILDER_DB`) dos bancos de dados exclusivos das APIs construídas pelos usuários (`api_databases`).

---

## Sumário

1. [Visão Geral e Arquitetura](#1-visão-geral-e-arquitetura)
2. [Principais Recursos](#2-principais-recursos)
3. [Requisitos do Ambiente](#3-requisitos-do-ambiente)
4. [Instalação](#4-instalação)
   - [Opção A — Desenvolvimento Local (`php -S` + `router.php`)](#opção-a--desenvolvimento-local-php--s--routerphp)
   - [Opção B — Instalador Interativo LAMP (Fedora / Debian)](#opção-b--instalador-interativo-lamp-fedora--debian)
   - [Referência das Variáveis de Ambiente (`.env`)](#referência-das-variáveis-de-ambiente-env)
5. [Guia Rápido de Uso](#5-guia-rápido-de-uso)
   - [Autenticação OAuth2 (`POST /oauth/token`)](#autenticação-oauth2-post-oauthtoken)
   - [Contrato das Rotinas PHP](#contrato-das-rotinas-php)
   - [Respostas Padrão, Semântica HTTP e CORS](#respostas-padrão-semântica-http-e-cors)
6. [Matriz de Permissões (RBAC)](#6-matriz-de-permissões-rbac)
7. [Estrutura do Repositório](#7-estrutura-do-repositório)
8. [Deploy em Produção e Hardening de Servidor](#8-deploy-em-produção-e-hardening-de-servidor)
9. [Testes Automatizados e Qualidade](#9-testes-automatizados-e-qualidade)
10. [Versão, Autor e Licença](#10-versão-autor-e-licença)

---

## 1. Visão Geral e Arquitetura

A plataforma reúne, em uma única base de código modular (PSR-4 `App\`), quatro componentes principais com separação clara de rotas para eliminar qualquer risco de colisão:

| Prefixo de Rota | Componente | Finalidade |
| :--- | :--- | :--- |
| `/` | Redirecionador Inicial | Encaminha automaticamente para `/install`, `/admin/dashboard` ou `/login`. |
| `/install` | Assistente de Instalação | Valida ambiente/banco, aplica `database/install.sql`, cria o primeiro `admin` e bloqueia a si mesmo via `storage/installed.lock`. |
| `/login` e `/logout` | Autenticação do Painel | Login com proteção contra força bruta (`RateLimitMiddleware`) e logout exclusivo via `POST` com CSRF. |
| `/admin/...` | Painel Administrativo | Gestão de endpoints, verbos HTTP, rotinas PHP, contas OAuth2, bancos das APIs, usuários, logs, configurações, API Tester, Mini Executor SQL e documentação. |
| `/oauth/token` | Servidor OAuth2 Público | Emissão de tokens opacos `Bearer` via `grant_type=client_credentials` (RFC 6749 / RFC 6750). |
| `/api/...` | Engine REST Dinâmica | Resolve e executa em tempo real os endpoints dinâmicos criados pelos usuários. |

### Separação Obrigatória de Bancos de Dados

* **Banco Principal (`API_BUILDER_DB`):** armazena apenas a configuração e governança da plataforma (`users`, `oauth_clients`, `oauth_access_tokens`, `api_databases`, `api_endpoints`, `api_endpoint_methods`, `api_routines`, `api_request_logs`, `audit_logs`, `rate_limits`, `app_settings`).
* **Bancos das APIs (`api_databases`):** bancos MariaDB/MySQL dedicados aos dados de negócio manipulados pelas rotinas dos usuários. As credenciais são armazenadas com criptografia **AES-256-GCM** em repouso.
  * Na execução de um endpoint, a engine usa o banco definido no verbo (`api_endpoint_methods.api_database_id`); se vazio, herda o banco padrão do endpoint (`api_endpoints.api_database_id`); se ambos forem nulos, injeta `$db = null`. Caso o banco vinculado esteja inativo, a API retorna `503 Service Unavailable`.

---

## 2. Principais Recursos

### Arquitetura e Segurança (OWASP Top 10)
* **PHP 8.4+ Puro e Modular:** Zero frameworks, zero Composer obrigatório, autoloader próprio PSR-4 (`App\` → `app/`), tipagem estrita (`declare(strict_types=1)`) e injeção de dependência explícita (sem `global` ou singletons ocultos).
* **Frontend Nativo e CSP Estrito:** Todo o HTML é renderizado via `echo` em classes de View com escape XSS centralizado (`htmlspecialchars`), e todo CSS/JS reside em `public_html/assets/` sem código inline (`unsafe-inline` desabilitado no `Content-Security-Policy`).
* **Proteção de Credenciais e Sessão:** `.env` fora de `public_html/`, senhas com `Argon2id` (fallback `Bcrypt`), criptografia de senhas de banco com `AES-256-GCM`, proteção CSRF (`_csrf_token` e `X-CSRF-Token` com `hash_equals`), cookies `HttpOnly` + `SameSite=Strict` + `Secure` (em HTTPS), rate limit contra força bruta e validação em tempo real de `users.is_active` e `role`.
* **Headers de Segurança e *Redaction* de Logs:** `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies`, HSTS em HTTPS e mascaramento automático de senhas, `client_secret`, tokens `Bearer`, `APP_ENCRYPTION_KEY` e headers sensíveis nos logs.

### Engine REST Dinâmica (`/api/...`)
* **Roteamento Inteligente:** Suporte a parâmetros dinâmicos (`/api/v1/clients/{id}`), detecção de conflitos estruturais e precedência de rotas estáticas sobre dinâmicas (`/api/v1/users/me` vence `/api/v1/users/{id}`).
* **Dois Modos de Rotinas PHP (Versionadas):**
  * **Editor Inline:** código salvo em banco (`api_routines.source_code`) e materializado automaticamente em `storage/scripts/` (sem uso de `eval()`).
  * **Upload Seguro de Scripts `.php`:** validação de extensão, MIME real via `finfo`, abertura `<?php`, limite de tamanho, renomeação segura por hash/UUID e proteção anti-*path traversal* via `realpath()` estritamente dentro de `storage/scripts/`.
* **Execução Isolada:** inclusão via `include` dentro de **Closure estática isolada** (sem acesso a `$this`), captura de saídas acidentais (`ob_start()` / `ob_end_clean()`), timeout configurável e validação de sintaxe + política configurável de funções PHP bloqueadas.
* **CORS e Preflight:** headers `Access-Control-Allow-*` configuráveis globalmente e resposta automática a requisições `OPTIONS`.

### OAuth2, Bancos de Dados e Ferramentas Operacionais
* **Servidor OAuth2 (RFC 6749 / RFC 6750):** cadastro de clientes com exibição única do `client_secret`, tokens opacos armazenados apenas como hash SHA-256, validação em tempo constante (`hash_equals`), escopos, revogação manual e limpeza de tokens expirados.
* **Gestão de Bancos de Dados das APIs:** CRUD com teste de conexão, tentativa automática de `CREATE DATABASE` quando há privilégio (com validação estrita do nome) e instruções integradas de fallback manual.
* **Observabilidade e Produtividade:**
  * **Dashboard (`/admin/dashboard`):** métricas de endpoints, verbos, contas OAuth2, bancos e requisições das últimas 24h.
  * **Logs (`/admin/logs`):** requisições da API com filtros/paginação/expurgo, trilha de auditoria do painel e visualização de logs de erro do sistema.
  * **API Tester:** testador integrado via `fetch()` nativo no navegador (sem SSRF e sem deadlock no `php -S`).
  * **Mini Executor SQL (`/admin/databases/{id}/sql`):** restrito ao perfil `admin`, operando exclusivamente sobre `api_databases`, com confirmação explícita, limite de 200 linhas e auditoria obrigatória.
  * **Documentação Dinâmica (`/admin/docs`):** gerada automaticamente a partir dos endpoints ativos, com requisitos OAuth2 e exemplos prontos em `curl`.
  * **Suporte a Subcaminho:** funciona tanto na raiz de um domínio (`https://api.exemplo.com`) quanto em subcaminho (`http://localhost/caminho`).

### Algumas Páginas da Aplicação

![Dashboard](img/dashboard.png)

![Endpoints & Rotinas PHP](img/endpoints_rotinas_php.png)

![Bancos de Dados das APIs](img/bancos_de_dados.png)

![Contas e Tokens OAuth2](img/contas_tokens.png)

![Logs & Auditoria](img/logs_auditoria.png)

![Documentação Dinâmica da API](img/documentacao_dinamica.png)

---

## 3. Requisitos do Ambiente

| Componente | Requisito Mínimo |
| :--- | :--- |
| **PHP** | `8.4` ou superior |
| **Extensões PHP Obrigatórias** | `pdo`, `pdo_mysql`, `openssl`, `json`, `mbstring`, `fileinfo`, `ctype`, `tokenizer` |
| **Banco de Dados** | MariaDB `10.6+` ou MySQL `8.0+` |
| **Servidor Web (Produção)** | Apache `2.4+` com `mod_rewrite` (`DocumentRoot` apontando exclusivamente para `public_html/`) |
| **Servidor Web (Desenvolvimento)** | Servidor embutido do PHP utilizando o script roteador `router.php` |

---

## 4. Instalação

### Opção A — Desenvolvimento Local (`php -S` + `router.php`)

#### 1. Clonar o repositório
```bash
git clone https://github.com/<seu-usuario>/restful_api_php.git
cd restful_api_php
```

#### 2. Criar e configurar o arquivo `.env`
O arquivo `.env` deve permanecer na **raiz do projeto** (um nível **acima** de `public_html/`) e **nunca** deve ser versionado no Git:

```bash
cp .env.example .env
```

Gere a chave de criptografia AES-256-GCM (**exatamente 64 caracteres hexadecimais = 32 bytes**):

```bash
php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
```

Edite o arquivo `.env` preenchendo `APP_ENCRYPTION_KEY`, `APP_URL` e as credenciais do banco principal (`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`, `DB_CHARSET`).

#### 3. Criar o banco de dados principal no MariaDB/MySQL
Crie o banco vazio informado em `DB_NAME` (por padrão `api_builder_db`):

```sql
CREATE DATABASE IF NOT EXISTS `api_builder_db`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
```

#### 4. Iniciar o servidor local com `router.php`
> **Importante:** o servidor embutido `php -S` ignora `.htaccess`; utilize sempre o arquivo `router.php` para roteamento correto das URLs e bloqueio de arquivos internos.

```bash
php -S localhost:8000 -t public_html router.php
```

#### 5. Concluir o Assistente de Instalação Web
1. Acesse `http://localhost:8000/install`.
2. Verifique os diagnósticos de ambiente (`.env`, `APP_ENCRYPTION_KEY`, versão e extensões PHP, permissões em `storage/` e conexão com o banco principal).
3. Cadastre o primeiro usuário administrador (`admin`) e conclua a instalação.
4. O assistente aplicará `database/install.sql`, criará a conta `admin` e gravará `storage/installed.lock`, bloqueando `/install` permanentemente.

---

### Opção B — Instalador Interativo LAMP (Fedora / Debian)

Para ambientes Linux com pilha LAMP local (**Fedora 44** e **Debian 13**, com detecção automática de distribuição), o repositório inclui scripts interativos completos:

* **Instalação:**
  ```bash
  sudo bash install_lamp.sh
  ```
  O instalador permite escolher entre publicação em **subcaminho (`Alias`)** ou **raiz de `VirtualHost`**, configurando automaticamente banco de dados, `.env`, `APP_URL`, `RewriteBase` no `.htaccess`, Apache e contextos SELinux (quando aplicável). Ao finalizar, basta abrir a URL `/install` no navegador para criar o primeiro administrador.

* **Desinstalação:**
  ```bash
  sudo bash uninstall_lamp.sh
  ```
  Remove a configuração do Apache (`Alias`/`VirtualHost`), contextos SELinux, arquivos instalados e, opcionalmente, o banco de dados principal e o usuário dedicado no MariaDB/MySQL.

---

### Referência das Variáveis de Ambiente (`.env`)

| Variável | Obrigatória | Exemplo / Padrão | Descrição |
| :--- | :---: | :--- | :--- |
| `APP_ENV` | Sim | `development` / `production` | Define o ambiente da aplicação (em `production`, oculta detalhes de erro). |
| `APP_DEBUG` | Sim | `false` | Habilita mensagens detalhadas apenas em desenvolvimento; mantenha `false` em produção. |
| `APP_URL` | Sim | `http://localhost:8000` | URL base da aplicação (suporta subcaminho, ex.: `http://localhost/api-builder`). |
| `APP_TIMEZONE` | Sim | `America/Sao_Paulo` | Fuso horário padrão exibido na aplicação. |
| `APP_ENCRYPTION_KEY` | Sim | *(64 chars hex)* | Chave binária de 32 bytes em hexadecimal usada pelo `Crypto` (AES-256-GCM). |
| `DB_HOST` | Sim | `127.0.0.1` | Host do servidor MariaDB/MySQL do banco principal. |
| `DB_PORT` | Sim | `3306` | Porta do servidor MariaDB/MySQL. |
| `DB_NAME` | Sim | `api_builder_db` | Nome do banco principal (`API_BUILDER_DB`). |
| `DB_USER` | Sim | `api_builder_user` | Usuário do banco principal. |
| `DB_PASS` | Sim | *(senha forte)* | Senha do usuário do banco principal. |
| `DB_CHARSET` | Sim | `utf8mb4` | Charset da conexão PDO. |
| `TRUSTED_PROXIES` | Não | `127.0.0.1,10.0.0.1` | Lista separada por vírgula de proxies confiáveis para `X-Forwarded-For`/`X-Forwarded-Proto`. Deixe vazio se não houver proxy reverso. |

---

## 5. Guia Rápido de Uso

Após concluir `/install` e fazer login em `/login`:

1. **(Opcional) Conecte um banco de dados de API** em **Bancos de Dados (`/admin/databases`)** e valide com **Testar Conexão**.
2. **(Opcional) Crie uma conta OAuth2** em **OAuth2 (`/admin/oauth`)**, definindo os escopos desejados (ex.: `clients:read clients:write`) e guardando o `client_secret` exibido uma única vez.
3. **Crie um endpoint** em **Endpoints (`/admin/endpoints`)** com caminho iniciando em `/api/` (ex.: `/api/v1/clients/{id}`).
4. **Configure o verbo HTTP** (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`), exigência de OAuth2/escopo e escreva a rotina PHP no editor inline (ou faça upload de um arquivo `.php`).
5. **Teste diretamente no API Tester** integrado ou consulte os comandos prontos em **Documentação (`/admin/docs`)**.

### Autenticação OAuth2 (`POST /oauth/token`)

Solicitando um token de acesso usando `client_credentials` (via corpo `x-www-form-urlencoded`, JSON ou `Authorization: Basic`):

```bash
curl -X POST http://localhost:8000/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=SEU_CLIENT_ID&client_secret=SEU_CLIENT_SECRET&scope=clients:read"
```

Resposta padrão (RFC 6749):

```json
{
  "access_token": "8f3c...a91e",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "clients:read"
}
```

Consumindo um endpoint protegido:

```bash
curl -X GET http://localhost:8000/api/v1/clients/42 \
  -H "Authorization: Bearer 8f3c...a91e"
```

### Contrato das Rotinas PHP

Toda rotina vinculada a um par `endpoint + verbo HTTP` é executada dentro de uma **Closure estática isolada** com as seguintes variáveis injetadas:

| Variável | Tipo | Descrição |
| :--- | :--- | :--- |
| `$request` | `App\Core\Request` | Query params (`$request->queryParam()`), corpo JSON/form (`$request->input()`), headers (`$request->header()`), método e IP. |
| `$response` | `App\Core\Response` | Helper de resposta (`$response->json($data, 200)`, `$response->errorJson('codigo', 'msg', 400)`). |
| `$params` | `array<string, string>` | Parâmetros dinâmicos da URL (ex.: `$params['id']` para `/api/v1/clients/{id}`). |
| `$db` | `?PDO` | Conexão PDO ativa com o banco exclusivo da API (sobrescrita do método ou padrão do endpoint) ou `null`. |
| `$auth` | `?array` | Contexto do cliente/token OAuth2 autenticado (`oauth_client_id`, `client_id`, `scopes`) ou `null` em rotas públicas. |

#### Exemplo de Rotina PHP (`GET /api/v1/clients/{id}`)

```php
<?php

declare(strict_types=1);

$clientId = (int) ($params['id'] ?? 0);
if ($clientId <= 0) {
    return $response->errorJson('invalid_id', 'Informe um ID numérico válido.', 400);
}

if ($db === null) {
    return $response->errorJson('no_database', 'Nenhum banco de dados vinculado a este endpoint.', 500);
}

$stmt = $db->prepare('SELECT id, name, email FROM clients WHERE id = :id LIMIT 1');
$stmt->execute(['id' => $clientId]);
$client = $stmt->fetch();

if (!is_array($client)) {
    return $response->errorJson('not_found', 'Cliente não encontrado.', 404);
}

return $response->json(['data' => $client], 200);
```

* **Retornos aceitos:** instância de `App\Core\Response`, `array` (serializado automaticamente como JSON `200`) ou `null` (`204 No Content`).
* **Saídas acidentais:** qualquer `echo`/`print` disparado dentro da rotina é capturado e descartado pelo buffer de saída para garantir respostas JSON válidas.

### Respostas Padrão, Semântica HTTP e CORS

Todos os erros gerados pelos middlewares ou pela engine seguem o envelope JSON padronizado:

```json
{
  "error": "unauthorized",
  "message": "Token de acesso ausente ou inválido.",
  "status": 401
}
```

| Status HTTP | Condição na Engine REST (`/api/...`) |
| :--- | :--- |
| `401 Unauthorized` | Token Bearer ausente, inválido, expirado, revogado ou de cliente inativo (inclui `WWW-Authenticate: Bearer`). |
| `403 Forbidden` | Token válido, mas sem o `required_scope` exigido pelo verbo HTTP. |
| `404 Not Found` | Endpoint inexistente ou desativado. |
| `405 Method Not Allowed` | Endpoint ativo, mas verbo HTTP não configurado/inativo (inclui header `Allow`). |
| `429 Too Many Requests` | Limite de requisições atingido (`RateLimitMiddleware`). |
| `503 Service Unavailable` | Banco de dados vinculado ao endpoint/verbo encontra-se desativado. |

---

## 6. Matriz de Permissões (RBAC)

| Módulo / Ação | `admin` | `developer` | `viewer` |
| :--- | :---: | :---: | :---: |
| Dashboard (`/admin/dashboard`) e Documentação (`/admin/docs`) | Sim | Sim | Sim |
| Alterar própria senha (`/admin/profile/password`) | Sim | Sim | Sim |
| Endpoints, Verbos HTTP e Rotinas PHP (`/admin/endpoints`) | Completo | Completo | Leitura |
| Testador Integrado (API Tester) | Sim | Sim | Não |
| Bancos de Dados das APIs (`/admin/databases`) | Completo | Completo | Não |
| Contas e Tokens OAuth2 (`/admin/oauth`) | Completo | Completo | Não |
| Logs de Requisições da API (`/admin/logs`) | Sim (+ expurgo) | Leitura | Leitura |
| Logs de Auditoria e Erros do Sistema | Sim | Não | Não |
| Gestão de Usuários e Reset de Senhas (`/admin/users`) | Completo | Não | Não |
| Configurações Globais (`/admin/settings`) e Mini Executor SQL | Completo | Não | Não |

---

## 7. Estrutura do Repositório

```text
restful_api_php/               <-- Raiz do repositório (ACIMA do DocumentRoot)
├── .env.example               <-- Modelo de variáveis de ambiente (copie para .env)
├── .gitignore                 <-- Protege .env, installed.lock, logs, scripts e arquivos temporários
├── LICENSE                    <-- Texto integral da Licença Apache 2.0
├── README.md                  <-- Documentação do projeto
├── router.php                 <-- Roteador local para `php -S localhost:8000 -t public_html router.php`
├── install_lamp.sh            <-- Instalador interativo LAMP (Fedora / Debian)
├── uninstall_lamp.sh          <-- Desinstalador interativo LAMP (Fedora / Debian)
├── app/                       <-- Código-fonte PHP 8.4+ (namespace PSR-4 App\)
│   ├── Config/                <-- AppConfig (configurações e resolução de subpath)
│   ├── Core/                  <-- Autoloader, EnvLoader, Database, Crypto, Session, Csrf, Security, Request, Response, Router, Logger
│   ├── Middleware/            <-- AuthMiddleware, RoleMiddleware, CsrfMiddleware, OAuth2Middleware, RateLimitMiddleware
│   ├── Models/                <-- Entidades, interfaces e repositórios PDO
│   ├── Services/              <-- OAuth2Service, ApiEngineService, EndpointExecutor, PhpRoutineValidator, UploadService, SqlExecutorService etc.
│   ├── Controllers/           <-- Controladores do painel, instalador, OAuth2 e engine REST
│   └── Views/                 <-- Classes de View que imprimem 100% do HTML via echo (BaseView, Layout, Auth, Dashboard, Endpoints, OAuth, Databases, Logs, Settings, Users, Install)
├── database/
│   └── install.sql            <-- Schema SQL completo do banco principal (InnoDB / utf8mb4)
├── img/                       <-- Screenshots de páginas para o README
├── storage/                   <-- Armazenamento interno fora da web
│   ├── logs/                  <-- Logs de erro da aplicação
│   ├── scripts/               <-- Rotinas PHP (inline materializadas e uploads)
│   └── temp/                  <-- Arquivos temporários
├── tests/                     <-- Suítes de testes CLI em PHP puro + auditoria estática
└── public_html/               <-- ÚNICA pasta exposta ao servidor web
    ├── .htaccess              <-- Reescrita Apache, bloqueio de extensões sensíveis e repasse de HTTP_AUTHORIZATION
    ├── index.php              <-- Front Controller (Bootstrap + Dispatch)
    └── assets/
        ├── css/               <-- Folhas de estilo nativas
        └── js/                <-- Scripts nativos (editor, confirmações, API Tester)
```

---

## 8. Deploy em Produção e Hardening de Servidor

> **Defesa em Profundidade:** O bloqueio de funções PHP via análise de tokens (`PhpRoutineValidator`) é uma camada complementar da aplicação e **não substitui** o isolamento no servidor web, sistema operacional e `php.ini`.

### 8.1. Apache 2.4+ (`VirtualHost` dedicado ou `Alias` em subcaminho)

Aponte o `DocumentRoot` (ou `Alias`) **exclusivamente** para `public_html/`, mantendo `.env`, `app/`, `database/` e `storage/` fora da raiz web.

#### Modo A — Raiz de um VirtualHost dedicado (`https://api.exemplo.com`)
```apache
<VirtualHost *:443>
    ServerName api.exemplo.com
    DocumentRoot /var/www/restful_api_php/public_html

    <Directory /var/www/restful_api_php/public_html>
        Options -Indexes +SymLinksIfOwnerMatch
        DirectoryIndex index.php
        AllowOverride All
        Require all granted
        CGIPassAuth On
    </Directory>

    # Configure TLS/HTTPS (ex.: Let's Encrypt / certificado válido)
    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/api.exemplo.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/api.exemplo.com/privkey.pem
</VirtualHost>
```

#### Modo B — Subcaminho dentro de um host existente (`http://localhost/caminho`)
Para publicar em um subcaminho preservando o `DocumentRoot` principal do servidor:

1. Defina `APP_URL=http://localhost/caminho` no `.env` (a aplicação deriva automaticamente o prefixo base).
2. Configure `RewriteBase /caminho/` logo abaixo de `RewriteEngine On` em `public_html/.htaccess`.
3. Crie um arquivo de `Alias` no Apache (`/etc/httpd/conf.d/api-builder.conf` no Fedora ou `/etc/apache2/conf-available/api-builder.conf` + `a2enconf api-builder` no Debian):

```apache
Alias /caminho "/var/www/restful_api_php/public_html"

<Directory "/var/www/restful_api_php/public_html">
    Options -Indexes +SymLinksIfOwnerMatch
    DirectoryIndex index.php
    AllowOverride All
    Require all granted
    CGIPassAuth On
</Directory>
```

> **Nota sobre o header `Authorization`:** Em ambientes Apache com PHP-FPM/FastCGI, mantenha `CGIPassAuth On` habilitado (e a regra de repasse de `HTTP_AUTHORIZATION` em `public_html/.htaccess`) para que `Authorization: Basic` e `Authorization: Bearer` cheguem corretamente ao PHP.

### 8.2. Hardening do `php.ini` (Recomendado em Produção)

```ini
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On

; Isola acesso de arquivos ao diretório da aplicação
open_basedir = "/var/www/restful_api_php:/tmp"

; Bloqueia execução de comandos de sistema operacional no nível do runtime PHP
disable_functions = "exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,pcntl_fork,dl,show_source,highlight_file"

; Hardening de sessões e uploads
session.use_strict_mode = 1
session.use_only_cookies = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = "Strict"
file_uploads = On
upload_max_filesize = 2M
post_max_size = 4M
```

### 8.3. Permissões de Sistema de Arquivos

Garanta que o usuário do servidor web (ex.: `www-data` no Debian/Ubuntu ou `apache` no Fedora/RHEL) tenha permissão apenas de leitura no código/configuração e escrita exclusivamente em `storage/`:

```bash
chown -R root:www-data /var/www/restful_api_php
find /var/www/restful_api_php -type d -exec chmod 750 {} \;
find /var/www/restful_api_php -type f -exec chmod 640 {} \;

chmod 640 /var/www/restful_api_php/.env
chmod -R 770 /var/www/restful_api_php/storage
```

### 8.4. Checklist de Produção no `.env` e Banco de Dados
* Defina `APP_ENV=production` e `APP_DEBUG=false`.
* Configure `APP_URL` com `https://` em produção.
* Preencha `TRUSTED_PROXIES` **apenas** se a aplicação estiver atrás de um proxy reverso confiável (Nginx/Load Balancer); caso contrário, mantenha vazio para utilizar sempre `REMOTE_ADDR`.
* Crie usuários MariaDB/MySQL dedicados para cada banco cadastrado em `api_databases`, concedendo privilégios **somente** sobre o respectivo banco da API (nunca sobre `API_BUILDER_DB`).

---

## 9. Testes Automatizados e Qualidade

O projeto possui um executor consolidado em PHP CLI puro que executa:
1. Verificação de sintaxe (`php -l`) em todos os arquivos `.php` do projeto;
2. Auditoria estática de conformidade arquitetural (`declare(strict_types=1)`, zero HTML fora de `<?php`, zero `global` em `app/`, zero JS/CSS inline nas Views);
3. Todas as **9 suítes de testes automatizados** (Core, Autenticação/Instalação, Dashboard/Usuários, Bancos de Dados, OAuth2, Endpoints/Engine REST, Logs/Configurações/SQL/Docs, Auditoria OWASP e Publicação em Subcaminho).

Execute tudo com um único comando:

```bash
php tests/run_all_tests.php
```

Ou execute cada suíte individualmente:

```bash
php tests/run_core_tests.php
php tests/run_cycle2_tests.php
php tests/run_cycle3_tests.php
php tests/run_cycle4_tests.php
php tests/run_cycle5_tests.php
php tests/run_cycle6_tests.php
php tests/run_cycle7_tests.php
php tests/run_cycle8_owasp_tests.php
php tests/run_subpath_tests.php
```

---

## 10. Versão, Autor e Licença

* **Repositório:** `restful_api_php`
* **Versão:** `0.5`
* **Autor:** Daniel Madeira
* **Licença:** [Apache License 2.0](LICENSE)

```text
Copyright 2026 Daniel Madeira

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
