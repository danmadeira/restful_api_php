#!/usr/bin/env bash
# ============================================================================
# PHP RESTful API Builder — Instalador Interativo para LAMP Local
# Compatível com Fedora 44 e Debian 13 (detecção automática de distribuição)
#
# Execução:
#   sudo bash install_lamp.sh
#   ou diretamente como root:
#   bash install_lamp.sh
#
# Ao finalizar, a aplicação estará pronta para o Passo 4 do README (/install).
# ============================================================================

set -Eeuo pipefail
umask 027

# ----------------------------------------------------------------------------
# Cores e utilitários de saída
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    readonly C_RESET=$'\033[0m'
    readonly C_BOLD=$'\033[1m'
    readonly C_RED=$'\033[0;31m'
    readonly C_GREEN=$'\033[0;32m'
    readonly C_YELLOW=$'\033[0;33m'
    readonly C_BLUE=$'\033[0;34m'
    readonly C_CYAN=$'\033[0;36m'
else
    readonly C_RESET=''
    readonly C_BOLD=''
    readonly C_RED=''
    readonly C_GREEN=''
    readonly C_YELLOW=''
    readonly C_BLUE=''
    readonly C_CYAN=''
fi

TEMP_FILES=()

cleanup() {
    local f
    for f in "${TEMP_FILES[@]:-}"; do
        if [[ -n "$f" && -e "$f" ]]; then
            rm -f "$f"
        fi
    done
}
trap cleanup EXIT

on_error() {
    local exit_code=$?
    local line_no=$1
    echo ""
    echo "${C_RED}${C_BOLD}[ERRO]${C_RESET} Falha inesperada na linha ${line_no} (código de saída: ${exit_code})." >&2
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR

info()    { echo "${C_BLUE}[INFO]${C_RESET} $*"; }
ok()      { echo "${C_GREEN}[OK]${C_RESET} $*"; }
warn()    { echo "${C_YELLOW}[AVISO]${C_RESET} $*"; }
err()     { echo "${C_RED}[ERRO]${C_RESET} $*" >&2; }
section() {
    echo ""
    echo "${C_CYAN}${C_BOLD}========================================================================${C_RESET}"
    echo "${C_CYAN}${C_BOLD}  $*${C_RESET}"
    echo "${C_CYAN}${C_BOLD}========================================================================${C_RESET}"
}

# ----------------------------------------------------------------------------
# Prompts interativos seguros
# ----------------------------------------------------------------------------
prompt_default() {
    local label="$1"
    local default_val="$2"
    local reply=''
    read -r -p "${C_BOLD}${label}${C_RESET} [${default_val}]: " reply
    if [[ -z "$reply" ]]; then
        printf '%s' "$default_val"
    else
        printf '%s' "$reply"
    fi
}

prompt_yes_no() {
    local label="$1"
    local default_yn="${2:-S}"
    local hint reply
    if [[ "${default_yn^^}" == "S" ]]; then
        hint="S/n"
    else
        hint="s/N"
    fi

    while true; do
        read -r -p "${C_BOLD}${label}${C_RESET} [${hint}]: " reply
        reply="${reply:-$default_yn}"
        case "${reply,,}" in
            s|sim|y|yes) return 0 ;;
            n|nao|não|no) return 1 ;;
            *) warn "Responda com S (sim) ou N (não)." ;;
        esac
    done
}

prompt_secret() {
    local label="$1"
    local allow_empty="${2:-false}"
    local val=''
    while true; do
        read -r -s -p "${C_BOLD}${label}${C_RESET}: " val
        echo "" >&2
        if [[ -n "$val" || "$allow_empty" == "true" ]]; then
            printf '%s' "$val"
            return 0
        fi
        warn "O valor não pode ficar vazio." >&2
    done
}

prompt_new_password() {
    local label="$1"
    local p1='' p2=''
    while true; do
        read -r -s -p "${C_BOLD}${label}${C_RESET} (mín. 8 caracteres): " p1
        echo "" >&2
        if [[ ${#p1} -lt 8 ]]; then
            warn "A senha deve ter pelo menos 8 caracteres." >&2
            continue
        fi
        read -r -s -p "${C_BOLD}Confirme a senha${C_RESET}: " p2
        echo "" >&2
        if [[ "$p1" != "$p2" ]]; then
            warn "As senhas não conferem. Tente novamente." >&2
            continue
        fi
        printf '%s' "$p1"
        return 0
    done
}

normalize_path() {
    local p="$1"
    # Remove barras finais excedentes preservando '/'
    while [[ "$p" != "/" && "$p" == */ ]]; do
        p="${p%/}"
    done
    printf '%s' "$p"
}

is_subpath_or_same() {
    local child parent
    child="$(normalize_path "$1")"
    parent="$(normalize_path "$2")"
    [[ "$child" == "$parent" || "$child" == "${parent}/"* ]]
}

# Escapa valor para arquivo .env compatível com App\Core\EnvLoader
format_env_value() {
    local val="$1"
    if [[ "$val" =~ ^[a-zA-Z0-9_./:@,+-]*$ ]]; then
        printf '%s' "$val"
        return 0
    fi
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    val="${val//$'\n'/\\n}"
    val="${val//$'\r'/\\r}"
    val="${val//$'\t'/\\t}"
    printf '"%s"' "$val"
}

# Escapa string literal SQL para MariaDB/MySQL
sql_escape() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\'/\'\'}"
    printf '%s' "$val"
}

generate_hex_key_64() {
    if command -v php >/dev/null 2>&1; then
        php -r 'echo bin2hex(random_bytes(32));'
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
    fi
}

generate_strong_password() {
    if command -v php >/dev/null 2>&1; then
        php -r '
            $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%_-+=";
            $len = strlen($alphabet);
            $out = "";
            for ($i = 0; $i < 24; $i++) {
                $out .= $alphabet[random_int(0, $len - 1)];
            }
            echo $out;
        '
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 24 | tr -dc 'A-Za-z0-9@#%_-+=' | head -c 24
    else
        tr -dc 'A-Za-z0-9@#%_-+=' </dev/urandom | head -c 24
    fi
}

# ----------------------------------------------------------------------------
# 1. Verificação de privilégios (root / sudo) e origem do projeto
# ----------------------------------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
    err "Este script precisa ser executado como root ou com sudo."
    echo "Exemplo: sudo bash install_lamp.sh"
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_SOURCE_DIR="$SCRIPT_DIR"

section "PHP RESTful API Builder — Instalador LAMP Local"
if [[ -n "${SUDO_USER:-}" ]]; then
    info "Executando via sudo pelo usuário: ${SUDO_USER}"
else
    info "Executando diretamente como root."
fi

# ----------------------------------------------------------------------------
# 2. Detecção automática da distribuição (Fedora 44 / Debian 13)
# ----------------------------------------------------------------------------
section "1/8 — Detecção do Sistema Operacional"

DISTRO_FAMILY=""
OS_ID="desconhecido"
OS_VERSION="desconhecida"
OS_PRETTY="Linux"

if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-desconhecido}"
    OS_VERSION="${VERSION_ID:-desconhecida}"
    OS_PRETTY="${PRETTY_NAME:-${OS_ID} ${OS_VERSION}}"

    case "${OS_ID,,}" in
        fedora)
            DISTRO_FAMILY="fedora"
            ;;
        debian)
            DISTRO_FAMILY="debian"
            ;;
        *)
            if [[ "${ID_LIKE:-}" == *fedora* || "${ID_LIKE:-}" == *rhel* ]]; then
                DISTRO_FAMILY="fedora"
            elif [[ "${ID_LIKE:-}" == *debian* || "${ID_LIKE:-}" == *ubuntu* ]]; then
                DISTRO_FAMILY="debian"
            fi
            ;;
    esac
fi

if [[ -z "$DISTRO_FAMILY" ]]; then
    warn "Distribuição não identificada automaticamente (${OS_PRETTY})."
    echo "Selecione o perfil de LAMP mais próximo:"
    echo "  1) Fedora 44 (httpd, usuário apache, /etc/httpd/conf.d, SELinux)"
    echo "  2) Debian 13 (apache2, usuário www-data, /etc/apache2/sites-available)"
    while true; do
        choice="$(prompt_default "Perfil [1 ou 2]" "1")"
        case "$choice" in
            1) DISTRO_FAMILY="fedora"; break ;;
            2) DISTRO_FAMILY="debian"; break ;;
            *) warn "Opção inválida. Digite 1 ou 2." ;;
        esac
    done
fi

if [[ "$DISTRO_FAMILY" == "fedora" ]]; then
    APACHE_SERVICE="httpd"
    APACHE_USER="apache"
    APACHE_GROUP="apache"
    APACHE_VHOST_DIR="/etc/httpd/conf.d"
    APACHE_CONF_DIR="/etc/httpd/conf.d"
    APACHE_LOG_DIR_DEFAULT="/var/log/httpd"
    APACHE_TEST_CMD=("httpd" "-t")
    ok "Sistema detectado: ${OS_PRETTY} (perfil Fedora)"
    if [[ "$OS_ID" == "fedora" && "$OS_VERSION" != "44" ]]; then
        warn "Versão detectada: Fedora ${OS_VERSION} (otimizado para Fedora 44; mantendo perfil Fedora)."
    fi
else
    APACHE_SERVICE="apache2"
    APACHE_USER="www-data"
    APACHE_GROUP="www-data"
    APACHE_VHOST_DIR="/etc/apache2/sites-available"
    APACHE_CONF_DIR="/etc/apache2/conf-available"
    APACHE_LOG_DIR_DEFAULT="/var/log/apache2"
    APACHE_TEST_CMD=("apache2ctl" "configtest")
    ok "Sistema detectado: ${OS_PRETTY} (perfil Debian)"
    if [[ "$OS_ID" == "debian" && "$OS_VERSION" != "13" ]]; then
        warn "Versão detectada: Debian ${OS_VERSION} (otimizado para Debian 13; mantendo perfil Debian)."
    fi
fi

# ----------------------------------------------------------------------------
# 3. Verificação do ambiente LAMP existente (PHP 8.4+, extensões, Apache, DB)
# ----------------------------------------------------------------------------
section "2/8 — Verificação do Ambiente LAMP Existente"

if ! command -v php >/dev/null 2>&1; then
    err "PHP CLI não encontrado. Instale o stack LAMP com PHP 8.4+ antes de prosseguir."
    exit 1
fi

PHP_VERSION_FULL="$(php -r 'echo PHP_VERSION;')"
PHP_VERSION_OK="$(php -r 'echo version_compare(PHP_VERSION, "8.4.0", ">=") ? "1" : "0";')"
if [[ "$PHP_VERSION_OK" != "1" ]]; then
    err "PHP ${PHP_VERSION_FULL} encontrado, mas a aplicação exige PHP 8.4 ou superior."
    exit 1
fi
ok "PHP ${PHP_VERSION_FULL} detectado (>= 8.4)."

REQUIRED_EXTS=(pdo pdo_mysql openssl json mbstring fileinfo ctype tokenizer)
MISSING_EXTS=()
for ext in "${REQUIRED_EXTS[@]}"; do
    if ! php -m 2>/dev/null | grep -qi "^${ext}$"; then
        MISSING_EXTS+=("$ext")
    fi
done

if [[ ${#MISSING_EXTS[@]} -gt 0 ]]; then
    warn "Extensões PHP obrigatórias ausentes: ${MISSING_EXTS[*]}"
    if [[ "$DISTRO_FAMILY" == "fedora" ]]; then
        info "Sugestão Fedora 44: dnf install -y php-pdo php-mysqlnd php-mbstring php-xml php-json php-openssl php-fileinfo"
        if prompt_yes_no "Deseja tentar instalar as extensões PHP ausentes via dnf agora?" "S"; then
            dnf install -y php-pdo php-mysqlnd php-mbstring php-common php-cli php-fpm
        fi
    else
        info "Sugestão Debian 13: apt update && apt install -y php-mysql php-mbstring php-xml php-curl"
        if prompt_yes_no "Deseja tentar instalar as extensões PHP ausentes via apt agora?" "S"; then
            apt-get update
            apt-get install -y php-mysql php-mbstring php-common php-cli
        fi
    fi

    # Revalida extensões
    STILL_MISSING=()
    for ext in "${REQUIRED_EXTS[@]}"; do
        if ! php -m 2>/dev/null | grep -qi "^${ext}$"; then
            STILL_MISSING+=("$ext")
        fi
    done
    if [[ ${#STILL_MISSING[@]} -gt 0 ]]; then
        err "Ainda faltam extensões PHP obrigatórias: ${STILL_MISSING[*]}"
        exit 1
    fi
fi
ok "Todas as extensões PHP obrigatórias estão disponíveis (${REQUIRED_EXTS[*]})."

if ! command -v "${APACHE_TEST_CMD[0]}" >/dev/null 2>&1; then
    err "Servidor Apache (${APACHE_SERVICE}) não encontrado. Instale o Apache antes de executar este script."
    exit 1
fi
ok "Apache (${APACHE_SERVICE}) detectado."

DB_CLI=""
if command -v mariadb >/dev/null 2>&1; then
    DB_CLI="mariadb"
elif command -v mysql >/dev/null 2>&1; then
    DB_CLI="mysql"
else
    err "Cliente MariaDB/MySQL (mariadb ou mysql) não encontrado. Instale o servidor/cliente MariaDB/MySQL antes."
    exit 1
fi
ok "Cliente de banco de dados detectado: ${DB_CLI}"

# Verifica/inicia serviço de banco local se disponível
DB_SERVICE=""
for candidate_svc in mariadb mysql mysqld; do
    if systemctl list-unit-files "${candidate_svc}.service" 2>/dev/null | grep -q "${candidate_svc}.service"; then
        DB_SERVICE="$candidate_svc"
        break
    fi
done

if [[ -n "$DB_SERVICE" ]]; then
    if ! systemctl is-active --quiet "$DB_SERVICE"; then
        warn "Serviço ${DB_SERVICE} está parado."
        if prompt_yes_no "Deseja iniciar e habilitar o serviço ${DB_SERVICE} agora?" "S"; then
            systemctl enable --now "$DB_SERVICE"
            ok "Serviço ${DB_SERVICE} iniciado."
        fi
    else
        ok "Serviço ${DB_SERVICE} está ativo."
    fi
fi

# Verifica usuário/grupo do Apache
if ! id "$APACHE_USER" >/dev/null 2>&1; then
    err "Usuário do Apache '${APACHE_USER}' não existe neste sistema."
    exit 1
fi

# ----------------------------------------------------------------------------
# 4. Definição interativa dos caminhos de instalação
# ----------------------------------------------------------------------------
section "3/8 — Caminhos de Instalação da Aplicação"

while true; do
    SOURCE_DIR="$(normalize_path "$(prompt_default "Diretório de origem do código-fonte" "$DEFAULT_SOURCE_DIR")")"
    if [[ -f "${SOURCE_DIR}/public_html/index.php" && -f "${SOURCE_DIR}/database/install.sql" && -d "${SOURCE_DIR}/app" ]]; then
        break
    fi
    warn "O diretório '${SOURCE_DIR}' não parece conter o projeto PHP RESTful API Builder (app/, database/install.sql, public_html/index.php)."
done
ok "Origem validada: ${SOURCE_DIR}"

while true; do
    INSTALL_DIR="$(normalize_path "$(prompt_default "Diretório raiz onde a aplicação será instalada" "/var/www/restful_api_php")")"
    if [[ "$INSTALL_DIR" != /* || "$INSTALL_DIR" == "/" || "$INSTALL_DIR" == *\"* ]]; then
        warn "Informe um caminho absoluto válido (ex.: /var/www/restful_api_php)."
        continue
    fi
    if [[ "$INSTALL_DIR" == /home/* || "$INSTALL_DIR" == /root/* ]]; then
        warn "Diretórios sob /home ou /root costumam ter permissão 700 e podem causar HTTP 403 no Apache."
        if ! prompt_yes_no "Deseja continuar mesmo assim com '${INSTALL_DIR}'?" "N"; then
            continue
        fi
    fi
    break
done

while true; do
    PUBLIC_DIR="$(normalize_path "$(prompt_default "Diretório público (DocumentRoot do Apache)" "${INSTALL_DIR}/public_html")")"
    if [[ "$PUBLIC_DIR" != /* || "$PUBLIC_DIR" == "/" || "$PUBLIC_DIR" == *\"* ]]; then
        warn "Informe um caminho absoluto válido para o DocumentRoot."
        continue
    fi
    if is_subpath_or_same "$INSTALL_DIR" "$PUBLIC_DIR"; then
        warn "Por segurança, o DocumentRoot NÃO pode ser igual nem diretório pai da raiz da aplicação (exporia .env e app/)."
        continue
    fi
    break
done

while true; do
    STORAGE_DIR="$(normalize_path "$(prompt_default "Diretório de armazenamento interno (logs, scripts e temp)" "${INSTALL_DIR}/storage")")"
    if [[ "$STORAGE_DIR" != /* || "$STORAGE_DIR" == "/" || "$STORAGE_DIR" == *\"* ]]; then
        warn "Informe um caminho absoluto válido para o diretório storage."
        continue
    fi
    if is_subpath_or_same "$STORAGE_DIR" "$PUBLIC_DIR"; then
        warn "Por segurança, o diretório storage NÃO pode ficar dentro do DocumentRoot (${PUBLIC_DIR})."
        continue
    fi
    break
done

while true; do
    ENV_FILE="$(normalize_path "$(prompt_default "Caminho completo do arquivo .env (fora do DocumentRoot)" "${INSTALL_DIR}/.env")")"
    if [[ "$ENV_FILE" != /* || "$ENV_FILE" == "/" || "$ENV_FILE" == *\"* ]]; then
        warn "Informe um caminho absoluto válido para o arquivo .env."
        continue
    fi
    if is_subpath_or_same "$ENV_FILE" "$PUBLIC_DIR"; then
        warn "Por segurança, o arquivo .env NÃO pode ficar dentro do DocumentRoot (${PUBLIC_DIR})."
        continue
    fi
    break
done

echo ""
info "Resumo dos caminhos:"
echo "  - Origem:        ${SOURCE_DIR}"
echo "  - Raiz da App:   ${INSTALL_DIR}"
echo "  - DocumentRoot:  ${PUBLIC_DIR}"
echo "  - Storage:       ${STORAGE_DIR}"
echo "  - Arquivo .env:  ${ENV_FILE}"

if ! prompt_yes_no "Confirma estes caminhos?" "S"; then
    err "Instalação cancelada pelo usuário."
    exit 1
fi

# ----------------------------------------------------------------------------
# 5. Configuração Web, Subcaminho/Apache, Ambiente e Chaves Criptográficas
# ----------------------------------------------------------------------------
section "4/8 — Configuração da Aplicação, Publicação Apache e Chaves"

echo "Como deseja publicar a aplicação no Apache?"
echo "  1) Subcaminho em um host existente — ex.: http://localhost/api-builder (usa Alias; preserva outros projetos no host)"
echo "  2) Raiz de um VirtualHost dedicado — ex.: http://api-builder.local ou http://localhost:8080"
PUBLISH_MODE=""
while true; do
    pub_choice="$(prompt_default "Modo de publicação [1 ou 2]" "1")"
    case "$pub_choice" in
        1) PUBLISH_MODE="subpath"; break ;;
        2) PUBLISH_MODE="root"; break ;;
        *) warn "Opção inválida. Digite 1 (subcaminho) ou 2 (raiz do VirtualHost)." ;;
    esac
done

APP_SUBPATH=""
VHOST_NAME_DEFAULT="api-builder.conf"
APACHE_LOG_DIR="$APACHE_LOG_DIR_DEFAULT"

if [[ "$PUBLISH_MODE" == "subpath" ]]; then
    while true; do
        SERVER_NAME="$(prompt_default "Hostname de acesso (ex.: localhost)" "localhost")"
        if [[ "$SERVER_NAME" =~ ^[a-zA-Z0-9.-]{1,253}$ ]]; then
            break
        fi
        warn "Informe apenas o hostname/domínio (sem http://, porta ou barras). Ex.: localhost"
    done

    while true; do
        HTTP_PORT="$(prompt_default "Porta HTTP do Apache" "80")"
        if [[ "$HTTP_PORT" =~ ^[0-9]+$ ]] && (( HTTP_PORT >= 1 && HTTP_PORT <= 65535 )); then
            break
        fi
        warn "Informe uma porta TCP válida entre 1 e 65535."
    done

    while true; do
        RAW_SUBPATH="$(prompt_default "Subcaminho na URL a partir do host (ex.: /api-builder ou /projetos/api)" "/api-builder")"
        # Normaliza: garante barra inicial, colapsa barras repetidas e remove barra final
        RAW_SUBPATH="$(printf '%s' "$RAW_SUBPATH" | sed -E 's#^[[:space:]]+|[[:space:]]+$##g; s#/+#/#g')"
        if [[ -n "$RAW_SUBPATH" && "$RAW_SUBPATH" != /* ]]; then
            RAW_SUBPATH="/${RAW_SUBPATH}"
        fi
        RAW_SUBPATH="$(normalize_path "$RAW_SUBPATH")"

        if [[ "$RAW_SUBPATH" == "/" || -z "$RAW_SUBPATH" ]]; then
            warn "Informe um subcaminho não vazio (ex.: /api-builder). Para instalar na raiz, escolha o modo 2."
            continue
        fi
        if [[ "$RAW_SUBPATH" == *".."* ]]; then
            warn "O subcaminho não pode conter '..'."
            continue
        fi
        if [[ ! "$RAW_SUBPATH" =~ ^/[a-zA-Z0-9._-]+(/[a-zA-Z0-9._-]+)*$ ]]; then
            warn "Subcaminho inválido. Use apenas letras, números, '-', '_' e '.' separados por '/' (ex.: /api-builder)."
            continue
        fi
        APP_SUBPATH="$RAW_SUBPATH"
        break
    done
    ok "Subcaminho definido: ${APP_SUBPATH}"

    while true; do
        VHOST_FILE="$(normalize_path "$(prompt_default "Caminho do arquivo de configuração Alias do Apache (*.conf)" "${APACHE_CONF_DIR}/${VHOST_NAME_DEFAULT}")")"
        if [[ "$VHOST_FILE" != /* || "$VHOST_FILE" != *.conf ]]; then
            warn "O arquivo de configuração deve ser um caminho absoluto terminando em '.conf'."
            continue
        fi
        break
    done

    if [[ "$HTTP_PORT" == "80" ]]; then
        DEFAULT_APP_URL="http://${SERVER_NAME}${APP_SUBPATH}"
    else
        DEFAULT_APP_URL="http://${SERVER_NAME}:${HTTP_PORT}${APP_SUBPATH}"
    fi
else
    while true; do
        SERVER_NAME="$(prompt_default "ServerName do Apache (ex.: api-builder.local ou localhost)" "api-builder.local")"
        if [[ "$SERVER_NAME" =~ ^[a-zA-Z0-9.-]{1,253}$ ]]; then
            break
        fi
        warn "Informe apenas o hostname/domínio (sem http://, porta ou espaços). Ex.: api-builder.local"
    done

    while true; do
        HTTP_PORT="$(prompt_default "Porta HTTP do VirtualHost" "80")"
        if [[ "$HTTP_PORT" =~ ^[0-9]+$ ]] && (( HTTP_PORT >= 1 && HTTP_PORT <= 65535 )); then
            break
        fi
        warn "Informe uma porta TCP válida entre 1 e 65535."
    done

    while true; do
        VHOST_FILE="$(normalize_path "$(prompt_default "Caminho do arquivo VirtualHost do Apache (*.conf)" "${APACHE_VHOST_DIR}/${VHOST_NAME_DEFAULT}")")"
        if [[ "$VHOST_FILE" != /* || "$VHOST_FILE" != *.conf ]]; then
            warn "O arquivo VirtualHost deve ser um caminho absoluto terminando em '.conf'."
            continue
        fi
        break
    done

    while true; do
        APACHE_LOG_DIR="$(normalize_path "$(prompt_default "Diretório de logs do Apache" "$APACHE_LOG_DIR_DEFAULT")")"
        if [[ "$APACHE_LOG_DIR" != /* || "$APACHE_LOG_DIR" == "/" || "$APACHE_LOG_DIR" == *\"* ]]; then
            warn "Informe um caminho absoluto válido para os logs do Apache."
            continue
        fi
        break
    done

    if [[ "$HTTP_PORT" == "80" ]]; then
        DEFAULT_APP_URL="http://${SERVER_NAME}"
    else
        DEFAULT_APP_URL="http://${SERVER_NAME}:${HTTP_PORT}"
    fi
fi

APP_URL="$(prompt_default "URL base da aplicação (APP_URL)" "$DEFAULT_APP_URL")"
APP_URL="${APP_URL%/}"
if [[ "$PUBLISH_MODE" == "subpath" ]]; then
    APP_URL_PARSED_PATH="$(PHP_APP_URL="$APP_URL" php -r '
        $p = parse_url((string) getenv("PHP_APP_URL"), PHP_URL_PATH);
        $p = is_string($p) ? rtrim(preg_replace("#/+#", "/", "/" . ltrim($p, "/")) ?? "", "/") : "";
        echo $p;
    ')"
    if [[ "$APP_URL_PARSED_PATH" != "$APP_SUBPATH" ]]; then
        warn "O caminho de APP_URL ('${APP_URL_PARSED_PATH:-/}') difere do subcaminho Apache ('${APP_SUBPATH}'). A aplicação usa o caminho de APP_URL para gerar links e redirecionamentos."
    fi
fi

while true; do
    APP_ENV="$(prompt_default "Ambiente (APP_ENV: development | production)" "development")"
    case "${APP_ENV,,}" in
        development|production|testing) APP_ENV="${APP_ENV,,}"; break ;;
        *) warn "Informe development, production ou testing." ;;
    esac
done

if [[ "$APP_ENV" == "production" ]]; then
    APP_DEBUG="false"
else
    if prompt_yes_no "Ativar APP_DEBUG (exibir detalhes de erro em desenvolvimento)?" "N"; then
        APP_DEBUG="true"
    else
        APP_DEBUG="false"
    fi
fi

while true; do
    APP_TIMEZONE="$(prompt_default "Fuso horário padrão (APP_TIMEZONE)" "America/Sao_Paulo")"
    if php -r 'exit(in_array($argv[1], DateTimeZone::listIdentifiers(), true) ? 0 : 1);' "$APP_TIMEZONE"; then
        break
    fi
    warn "Fuso horário '${APP_TIMEZONE}' inválido. Exemplos válidos: America/Sao_Paulo, UTC, America/Fortaleza."
done
TRUSTED_PROXIES="$(prompt_default "Proxies reversos confiáveis (TRUSTED_PROXIES, deixe vazio se não houver)" "")"

# Chave criptográfica AES-256-GCM (64 caracteres hexadecimais = 32 bytes)
if prompt_yes_no "Gerar automaticamente uma nova chave criptográfica AES-256-GCM (APP_ENCRYPTION_KEY)?" "S"; then
    APP_ENCRYPTION_KEY="$(generate_hex_key_64)"
    ok "APP_ENCRYPTION_KEY (64 caracteres hex / 256 bits) gerada com sucesso."
else
    while true; do
        APP_ENCRYPTION_KEY="$(prompt_secret "Informe a APP_ENCRYPTION_KEY (exatamente 64 caracteres hexadecimais)")"
        if [[ "$APP_ENCRYPTION_KEY" =~ ^[0-9a-fA-F]{64}$ ]]; then
            ok "APP_ENCRYPTION_KEY validada."
            break
        fi
        warn "Formato inválido. A chave deve ter exatamente 64 caracteres hexadecimais (0-9, a-f)."
    done
fi

# ----------------------------------------------------------------------------
# 6. Configuração e Provisionamento do Banco de Dados (MariaDB / MySQL)
# ----------------------------------------------------------------------------
section "5/8 — Banco de Dados Principal (MariaDB / MySQL)"

DB_HOST="$(prompt_default "Host do MariaDB/MySQL (DB_HOST)" "127.0.0.1")"
while true; do
    DB_PORT="$(prompt_default "Porta do MariaDB/MySQL (DB_PORT)" "3306")"
    if [[ "$DB_PORT" =~ ^[0-9]+$ ]] && (( DB_PORT >= 1 && DB_PORT <= 65535 )); then
        break
    fi
    warn "Informe uma porta TCP válida entre 1 e 65535."
done

while true; do
    DB_NAME="$(prompt_default "Nome do banco principal da aplicação (DB_NAME)" "api_builder_db")"
    if [[ "$DB_NAME" =~ ^[a-zA-Z0-9_]{1,64}$ ]]; then
        break
    fi
    warn "Nome de banco inválido. Use apenas letras, números e sublinhado (1 a 64 caracteres)."
done
DB_CHARSET="utf8mb4"

# Helper para criar arquivo temporário seguro de credenciais do cliente MariaDB/MySQL
# Nota: executa no shell pai (via variável de saída) para registrar em TEMP_FILES e garantir remoção no EXIT
make_db_cnf() {
    local out_var="$1"
    local user="$2"
    local pass="$3"
    local host="$4"
    local port="$5"
    local use_socket="${6:-false}"
    local tmp_cnf
    tmp_cnf="$(mktemp /tmp/api_builder_db.XXXXXX)"
    chmod 600 "$tmp_cnf"
    TEMP_FILES+=("$tmp_cnf")

    {
        echo "[client]"
        echo "user=${user}"
        if [[ -n "$pass" ]]; then
            local esc_pass="${pass//\\/\\\\}"
            esc_pass="${esc_pass//\"/\\\"}"
            echo "password=\"${esc_pass}\""
        fi
        if [[ "$use_socket" != "true" ]]; then
            echo "host=${host}"
            echo "port=${port}"
        fi
    } > "$tmp_cnf"

    printf -v "$out_var" '%s' "$tmp_cnf"
}

run_db_admin_sql() {
    local cnf="$1"
    local sql="$2"
    "$DB_CLI" --defaults-extra-file="$cnf" --batch --raw <<< "$sql"
}

ADMIN_DB_CNF=""
info "Verificando acesso administrativo ao servidor de banco de dados..."

# Tenta conexão local via unix_socket como root (padrão MariaDB no Fedora 44 e Debian 13)
if [[ "$DB_HOST" == "127.0.0.1" || "$DB_HOST" == "localhost" ]]; then
    SOCKET_CNF=""
    make_db_cnf SOCKET_CNF "root" "" "$DB_HOST" "$DB_PORT" "true"
    if run_db_admin_sql "$SOCKET_CNF" "SELECT 1;" >/dev/null 2>&1; then
        ok "Conexão administrativa via unix_socket (root local) bem-sucedida."
        ADMIN_DB_CNF="$SOCKET_CNF"
    fi
fi

if [[ -z "$ADMIN_DB_CNF" ]]; then
    warn "A conexão automática via unix_socket não funcionou. Informe as credenciais administrativas do MariaDB/MySQL."
    while true; do
        DB_ADMIN_USER="$(prompt_default "Usuário administrador do MariaDB/MySQL" "root")"
        DB_ADMIN_PASS="$(prompt_secret "Senha do usuário '${DB_ADMIN_USER}' (deixe vazio se não houver)" "true")"
        TRY_CNF=""
        make_db_cnf TRY_CNF "$DB_ADMIN_USER" "$DB_ADMIN_PASS" "$DB_HOST" "$DB_PORT" "false"
        if run_db_admin_sql "$TRY_CNF" "SELECT 1;" >/dev/null 2>&1; then
            ok "Conexão administrativa estabelecida com sucesso."
            ADMIN_DB_CNF="$TRY_CNF"
            break
        fi
        warn "Não foi possível conectar com '${DB_ADMIN_USER}' em ${DB_HOST}:${DB_PORT}. Tente novamente."
    done
fi

# Criação do banco principal caso não exista
info "Garantindo existência do banco '${DB_NAME}' (utf8mb4_unicode_ci)..."
run_db_admin_sql "$ADMIN_DB_CNF" \
    "CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
ok "Banco de dados '${DB_NAME}' verificado/criado com sucesso."

# Usuário de banco para a aplicação (criar novo dedicado ou reutilizar existente)
CREATE_NEW_DB_USER="false"
DB_USER=""
DB_PASS=""

if prompt_yes_no "Deseja criar um novo usuário dedicado no MariaDB/MySQL apenas para '${DB_NAME}'? (Recomendado)" "S"; then
    CREATE_NEW_DB_USER="true"
    while true; do
        DB_USER="$(prompt_default "Nome do novo usuário de banco de dados" "api_builder_user")"
        if [[ "$DB_USER" =~ ^[a-zA-Z0-9_]{1,32}$ ]]; then
            break
        fi
        warn "Use apenas letras, números e sublinhado (1 a 32 caracteres)."
    done

    if prompt_yes_no "Gerar automaticamente uma senha forte para '${DB_USER}'?" "S"; then
        DB_PASS="$(generate_strong_password)"
        ok "Senha forte gerada para '${DB_USER}' (será salva exclusivamente no arquivo .env com permissão 640)."
    else
        DB_PASS="$(prompt_new_password "Digite a senha para o usuário '${DB_USER}'")"
    fi

    ESC_USER="$(sql_escape "$DB_USER")"
    ESC_PASS="$(sql_escape "$DB_PASS")"

    # Concede acesso via localhost e 127.0.0.1 (e host remoto caso informado)
    DB_USER_HOSTS=("localhost" "127.0.0.1")
    if [[ "$DB_HOST" != "localhost" && "$DB_HOST" != "127.0.0.1" ]]; then
        DB_USER_HOSTS+=("$DB_HOST")
    fi

    SQL_USER_SETUP=""
    for h in "${DB_USER_HOSTS[@]}"; do
        ESC_H="$(sql_escape "$h")"
        SQL_USER_SETUP+="CREATE USER IF NOT EXISTS '${ESC_USER}'@'${ESC_H}' IDENTIFIED BY '${ESC_PASS}';"
        SQL_USER_SETUP+="ALTER USER '${ESC_USER}'@'${ESC_H}' IDENTIFIED BY '${ESC_PASS}';"
        SQL_USER_SETUP+="GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${ESC_USER}'@'${ESC_H}';"
    done
    SQL_USER_SETUP+="FLUSH PRIVILEGES;"

    run_db_admin_sql "$ADMIN_DB_CNF" "$SQL_USER_SETUP"
    ok "Usuário '${DB_USER}' criado/atualizado com privilégios restritos ao banco '${DB_NAME}'."
else
    while true; do
        DB_USER="$(prompt_default "Usuário existente do banco de dados (DB_USER)" "api_builder_user")"
        DB_PASS="$(prompt_secret "Senha do usuário '${DB_USER}' (DB_PASS)" "true")"
        if [[ "$DB_USER" == "root" && -z "$DB_PASS" ]]; then
            warn "O usuário 'root' sem senha costuma usar autenticação unix_socket e falhará quando o Apache (${APACHE_USER}) conectar via PHP PDO."
            if ! prompt_yes_no "Deseja insistir com 'root' sem senha mesmo assim?" "N"; then
                continue
            fi
        fi
        APP_TEST_CNF=""
        make_db_cnf APP_TEST_CNF "$DB_USER" "$DB_PASS" "$DB_HOST" "$DB_PORT" "false"
        if "$DB_CLI" --defaults-extra-file="$APP_TEST_CNF" "$DB_NAME" -e "SELECT 1;" >/dev/null 2>&1; then
            ok "Credenciais de '${DB_USER}' validadas no banco '${DB_NAME}'."
            break
        fi
        warn "Não foi possível conectar ao banco '${DB_NAME}' com '${DB_USER}'."
        if prompt_yes_no "Deseja conceder privilégios em '${DB_NAME}' para '${DB_USER}' usando o acesso administrativo?" "S"; then
            ESC_USER="$(sql_escape "$DB_USER")"
            ESC_H="$(sql_escape "$DB_HOST")"
            run_db_admin_sql "$ADMIN_DB_CNF" \
                "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${ESC_USER}'@'${ESC_H}'; FLUSH PRIVILEGES;" || true
            if "$DB_CLI" --defaults-extra-file="$APP_TEST_CNF" "$DB_NAME" -e "SELECT 1;" >/dev/null 2>&1; then
                ok "Privilégios concedidos e conexão validada."
                break
            fi
        fi
    done
fi

# Teste final via PDO PHP (exatamente como a aplicação conecta)
info "Validando conexão PDO MySQL com as credenciais finais..."
PHP_PDO_CHECK_OUT="$(
    DB_TEST_HOST="$DB_HOST" \
    DB_TEST_PORT="$DB_PORT" \
    DB_TEST_NAME="$DB_NAME" \
    DB_TEST_USER="$DB_USER" \
    DB_TEST_PASS="$DB_PASS" \
    php -r '
        $dsn = sprintf("mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4", getenv("DB_TEST_HOST"), getenv("DB_TEST_PORT"), getenv("DB_TEST_NAME"));
        try {
            $pdo = new PDO($dsn, (string) getenv("DB_TEST_USER"), (string) getenv("DB_TEST_PASS"), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $pdo->query("SELECT 1");
            echo "OK";
        } catch (Throwable $e) {
            fwrite(STDERR, $e->getMessage() . PHP_EOL);
            exit(1);
        }
    '
)"
if [[ "$PHP_PDO_CHECK_OUT" != "OK" ]]; then
    err "Falha ao conectar via PDO PHP no banco '${DB_NAME}'."
    exit 1
fi
ok "Conexão PDO PHP com '${DB_NAME}' validada com sucesso."

# ----------------------------------------------------------------------------
# 7. Cópia dos arquivos, geração de .env, .htaccess e permissões
# ----------------------------------------------------------------------------
section "6/8 — Instalação dos Arquivos, .env, .htaccess e Permissões"

mkdir -p "$INSTALL_DIR" "$PUBLIC_DIR" "$STORAGE_DIR" "$(dirname "$ENV_FILE")"

# Copia diretórios do projeto sem levar .git, .env local, storage/installed.lock ou logs antigos
copy_dir_clean() {
    local src="$1"
    local dst="$2"
    mkdir -p "$dst"
    if command -v rsync >/dev/null 2>&1; then
        rsync -a --delete "$src/" "$dst/"
    else
        find "$dst" -mindepth 1 -delete
        cp -a "$src/." "$dst/"
    fi
}

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then
    info "Copiando aplicação de '${SOURCE_DIR}' para '${INSTALL_DIR}'..."
    copy_dir_clean "${SOURCE_DIR}/app" "${INSTALL_DIR}/app"
    copy_dir_clean "${SOURCE_DIR}/database" "${INSTALL_DIR}/database"
    cp -f "${SOURCE_DIR}/.env.example" "${INSTALL_DIR}/.env.example"
    if [[ -f "${SOURCE_DIR}/router.php" ]]; then
        cp -f "${SOURCE_DIR}/router.php" "${INSTALL_DIR}/router.php"
    fi
    if [[ -f "${SOURCE_DIR}/README.md" ]]; then
        cp -f "${SOURCE_DIR}/README.md" "${INSTALL_DIR}/README.md"
    fi
else
    info "Diretório de instalação coincide com a origem; preservando código-fonte no local."
fi

if [[ "${SOURCE_DIR}/public_html" != "$PUBLIC_DIR" ]]; then
    info "Copiando arquivos públicos para '${PUBLIC_DIR}'..."
    copy_dir_clean "${SOURCE_DIR}/public_html" "$PUBLIC_DIR"
fi

# Se PUBLIC_DIR foi colocado fora de ${INSTALL_DIR}/public_html, ajusta $basePath na cópia instalada
if [[ "$PUBLIC_DIR" != "${INSTALL_DIR}/public_html" ]]; then
    info "Ajustando \$basePath em '${PUBLIC_DIR}/index.php' para apontar para '${INSTALL_DIR}'..."
    PHP_INSTALL_DIR="$INSTALL_DIR" PHP_INDEX_FILE="${PUBLIC_DIR}/index.php" php -r '
        $file = (string) getenv("PHP_INDEX_FILE");
        $target = (string) getenv("PHP_INSTALL_DIR");
        $content = file_get_contents($file);
        if ($content === false) { exit(1); }
        $needle = "\$basePath = dirname(__DIR__);";
        $replacement = "\$basePath = " . var_export($target, true) . ";";
        $count = 0;
        $updated = str_replace($needle, $replacement, $content, $count);
        if ($count !== 1) { exit(2); }
        file_put_contents($file, $updated);
    '
    ok "\$basePath ajustado em '${PUBLIC_DIR}/index.php'."
fi

# Garante estrutura de storage/ (e symlink se o usuário escolheu caminho customizado)
mkdir -p "${STORAGE_DIR}/logs" "${STORAGE_DIR}/scripts" "${STORAGE_DIR}/temp"
touch "${STORAGE_DIR}/logs/.gitkeep" "${STORAGE_DIR}/scripts/.gitkeep" "${STORAGE_DIR}/temp/.gitkeep"

if [[ "$STORAGE_DIR" != "${INSTALL_DIR}/storage" ]]; then
    if [[ -e "${INSTALL_DIR}/storage" && ! -L "${INSTALL_DIR}/storage" ]]; then
        mv "${INSTALL_DIR}/storage" "${INSTALL_DIR}/storage.bak.$(date +%Y%m%d%H%M%S)"
    fi
    ln -sfn "$STORAGE_DIR" "${INSTALL_DIR}/storage"
    ok "Link simbólico criado: ${INSTALL_DIR}/storage -> ${STORAGE_DIR}"
fi

# Se houver installed.lock anterior, pergunta se deseja remover para permitir Passo 4 (/install)
if [[ -f "${STORAGE_DIR}/installed.lock" ]]; then
    warn "Arquivo '${STORAGE_DIR}/installed.lock' encontrado (indica instalação anterior concluída)."
    if prompt_yes_no "Deseja remover '${STORAGE_DIR}/installed.lock' para liberar o assistente /install (Passo 4 do README)?" "S"; then
        rm -f "${STORAGE_DIR}/installed.lock"
        ok "installed.lock removido."
    fi
fi

# Garante .htaccess completo no DocumentRoot
HTACCESS_FILE="${PUBLIC_DIR}/.htaccess"
if [[ ! -f "$HTACCESS_FILE" ]]; then
    info "Criando '${HTACCESS_FILE}' padrão com hardening e mod_rewrite..."
    cat > "$HTACCESS_FILE" <<'EOF'
Options -Indexes

# Impede acesso direto a arquivos ocultos (ex.: .htaccess, .env) e extensões sensíveis
<FilesMatch "(^\.|\.(sql|log|md|bak|ini|sh|lock)$)">
    Require all denied
</FilesMatch>

<IfModule mod_rewrite.c>
    RewriteEngine On

    # Repassa Authorization para $_SERVER['HTTP_AUTHORIZATION']
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]

    # Não reescreve arquivos ou diretórios reais em public_html/
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteCond %{REQUEST_FILENAME} !-d

    # Encaminha todas as demais requisições ao Front Controller
    RewriteRule ^ index.php [L]
</IfModule>
EOF
    ok "Arquivo .htaccess criado em '${HTACCESS_FILE}'."
else
    ok "Arquivo .htaccess presente em '${HTACCESS_FILE}'."
fi

# Sincroniza RewriteBase no .htaccess (obrigatório quando publicado via Alias em subcaminho)
PHP_HTACCESS_FILE="$HTACCESS_FILE" PHP_APP_SUBPATH="$APP_SUBPATH" php -r '
    $file = (string) getenv("PHP_HTACCESS_FILE");
    $subpath = trim((string) getenv("PHP_APP_SUBPATH"));
    $content = file_get_contents($file);
    if ($content === false) {
        exit(1);
    }

    // Remove qualquer RewriteBase anterior
    $cleaned = preg_replace("/^[ \t]*RewriteBase[ \t]+.*\R?/mi", "", $content);
    if (!is_string($cleaned)) {
        exit(2);
    }

    if ($subpath !== "") {
        $rewriteBase = rtrim($subpath, "/") . "/";
        $updated = preg_replace(
            "/^([ \t]*RewriteEngine[ \t]+On[ \t]*\R)/mi",
            "$1    RewriteBase " . $rewriteBase . "\n",
            $cleaned,
            1,
            $count
        );
        if (!is_string($updated) || $count !== 1) {
            exit(3);
        }
        $cleaned = $updated;
    }

    if (file_put_contents($file, $cleaned) === false) {
        exit(4);
    }
'
if [[ -n "$APP_SUBPATH" ]]; then
    ok "Diretiva 'RewriteBase ${APP_SUBPATH}/' configurada em '${HTACCESS_FILE}'."
else
    ok "Diretiva RewriteBase removida/mantida para publicação na raiz em '${HTACCESS_FILE}'."
fi

# Geração do arquivo .env (com backup se já existir)
if [[ -f "$ENV_FILE" ]]; then
    ENV_BACKUP="${ENV_FILE}.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$ENV_FILE" "$ENV_BACKUP"
    chmod 600 "$ENV_BACKUP"
    warn "Backup do .env existente salvo em: ${ENV_BACKUP}"
fi

cat > "$ENV_FILE" <<EOF
# Gerado automaticamente por install_lamp.sh em $(date -u '+%Y-%m-%d %H:%M:%S UTC')
APP_ENV=$(format_env_value "$APP_ENV")
APP_DEBUG=$(format_env_value "$APP_DEBUG")
APP_URL=$(format_env_value "$APP_URL")
APP_TIMEZONE=$(format_env_value "$APP_TIMEZONE")

# Chave de criptografia AES-256-GCM (64 caracteres hexadecimais = 32 bytes)
APP_ENCRYPTION_KEY=${APP_ENCRYPTION_KEY}

# Banco de dados principal do PHP RESTful API Builder (MariaDB / MySQL)
DB_HOST=$(format_env_value "$DB_HOST")
DB_PORT=${DB_PORT}
DB_NAME=${DB_NAME}
DB_USER=$(format_env_value "$DB_USER")
DB_PASS=$(format_env_value "$DB_PASS")
DB_CHARSET=${DB_CHARSET}

# Proxies reversos confiáveis (opcional)
TRUSTED_PROXIES=$(format_env_value "$TRUSTED_PROXIES")
EOF

if [[ "$ENV_FILE" != "${INSTALL_DIR}/.env" ]]; then
    ln -sfn "$ENV_FILE" "${INSTALL_DIR}/.env"
    ok "Link simbólico criado: ${INSTALL_DIR}/.env -> ${ENV_FILE}"
fi
ok "Arquivo .env criado em '${ENV_FILE}'."

# Valida o .env usando o próprio EnvLoader da aplicação
PHP_ENV_PATH="${INSTALL_DIR}/.env" PHP_APP_ROOT="$INSTALL_DIR" php -r '
    require_once getenv("PHP_APP_ROOT") . "/app/Core/EnvLoader.php";
    $loader = new App\Core\EnvLoader();
    $env = $loader->load((string) getenv("PHP_ENV_PATH"));
    $missing = $loader->missingRequiredKeys($env, ["APP_ENCRYPTION_KEY", "DB_HOST", "DB_NAME", "DB_USER"]);
    if ($missing !== []) {
        fwrite(STDERR, "Chaves ausentes: " . implode(", ", $missing) . PHP_EOL);
        exit(1);
    }
'
ok "Arquivo .env validado pelo EnvLoader da aplicação."

# Permissões seguras de sistema de arquivos
info "Aplicando ownership (root:${APACHE_GROUP}) e permissões restritas..."
chown -R "root:${APACHE_GROUP}" "$INSTALL_DIR" "$PUBLIC_DIR" "$STORAGE_DIR"
find "$INSTALL_DIR" -type d -exec chmod 750 {} \;
find "$INSTALL_DIR" -type f -exec chmod 640 {} \;
find "$PUBLIC_DIR" -type d -exec chmod 750 {} \;
find "$PUBLIC_DIR" -type f -exec chmod 640 {} \;

chown "root:${APACHE_GROUP}" "$ENV_FILE"
chmod 640 "$ENV_FILE"

chown -R "${APACHE_USER}:${APACHE_GROUP}" "$STORAGE_DIR"
find "$STORAGE_DIR" -type d -exec chmod 770 {} \;
find "$STORAGE_DIR" -type f -exec chmod 660 {} \;
if [[ -f "${INSTALL_DIR}/install_lamp.sh" ]]; then
    chmod 750 "${INSTALL_DIR}/install_lamp.sh"
fi
if [[ -f "${INSTALL_DIR}/uninstall_lamp.sh" ]]; then
    chmod 750 "${INSTALL_DIR}/uninstall_lamp.sh"
fi
ok "Permissões aplicadas com sucesso (storage gravável apenas pelo Apache; .env em 640)."

# ----------------------------------------------------------------------------
# 8. Configuração do Apache (Alias/VirtualHost, mod_rewrite, SELinux e /etc/hosts)
# ----------------------------------------------------------------------------
section "7/8 — Configuração do Apache (${PUBLISH_MODE}) e SELinux"

mkdir -p "$(dirname "$VHOST_FILE")"
if [[ "$PUBLISH_MODE" == "root" ]]; then
    mkdir -p "$APACHE_LOG_DIR"
fi

VHOST_LISTEN_DIRECTIVE=""
if [[ "$HTTP_PORT" != "80" ]]; then
    if [[ "$DISTRO_FAMILY" == "debian" ]]; then
        if ! grep -Eq "^[[:space:]]*Listen[[:space:]]+${HTTP_PORT}\b" /etc/apache2/ports.conf 2>/dev/null; then
            echo "Listen ${HTTP_PORT}" >> /etc/apache2/ports.conf
            ok "Adicionado 'Listen ${HTTP_PORT}' em /etc/apache2/ports.conf."
        fi
    else
        if ! grep -REq "^[[:space:]]*Listen[[:space:]]+(.*:)?${HTTP_PORT}\b" /etc/httpd/conf/ /etc/httpd/conf.d/ 2>/dev/null; then
            VHOST_LISTEN_DIRECTIVE="Listen ${HTTP_PORT}"
        fi
    fi
fi

# Apache mod_rewrite em .htaccess exige +SymLinksIfOwnerMatch ou +FollowSymLinks
DIR_OPTIONS="-Indexes +SymLinksIfOwnerMatch"
if [[ "$STORAGE_DIR" != "${INSTALL_DIR}/storage" || "$ENV_FILE" != "${INSTALL_DIR}/.env" ]]; then
    DIR_OPTIONS="-Indexes +FollowSymLinks"
fi

VHOST_BACKUP=""
if [[ -f "$VHOST_FILE" ]]; then
    VHOST_BACKUP="${VHOST_FILE}.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$VHOST_FILE" "$VHOST_BACKUP"
    warn "Backup da configuração Apache existente salvo em: ${VHOST_BACKUP}"
fi

if [[ "$PUBLISH_MODE" == "subpath" ]]; then
    cat > "$VHOST_FILE" <<EOF
# Configuração Alias gerada por install_lamp.sh — PHP RESTful API Builder
# Publicação em subcaminho: ${APP_SUBPATH} (preserva o DocumentRoot principal do servidor)
${VHOST_LISTEN_DIRECTIVE}
Alias ${APP_SUBPATH} "${PUBLIC_DIR}"

<Directory "${PUBLIC_DIR}">
    Options ${DIR_OPTIONS}
    DirectoryIndex index.php
    AllowOverride All
    Require all granted
    CGIPassAuth On
</Directory>
EOF
    ok "Configuração Alias (${APP_SUBPATH} -> ${PUBLIC_DIR}) criada em '${VHOST_FILE}'."
else
    cat > "$VHOST_FILE" <<EOF
# VirtualHost gerado por install_lamp.sh — PHP RESTful API Builder
${VHOST_LISTEN_DIRECTIVE}
<VirtualHost *:${HTTP_PORT}>
    ServerName ${SERVER_NAME}
    DocumentRoot "${PUBLIC_DIR}"

    <Directory "${PUBLIC_DIR}">
        Options ${DIR_OPTIONS}
        DirectoryIndex index.php
        AllowOverride All
        Require all granted
        CGIPassAuth On
    </Directory>

    ErrorLog "${APACHE_LOG_DIR}/api-builder-error.log"
    CustomLog "${APACHE_LOG_DIR}/api-builder-access.log" combined
</VirtualHost>
EOF
    ok "VirtualHost criado em '${VHOST_FILE}'."
fi

if [[ "$DISTRO_FAMILY" == "debian" ]]; then
    if [[ "$PUBLISH_MODE" == "subpath" ]]; then
        info "Habilitando mod_rewrite, mod_alias e configuração no Debian..."
        a2enmod rewrite alias >/dev/null
        CONF_NAME="$(basename "$VHOST_FILE" .conf)"
        if [[ "$(dirname "$VHOST_FILE")" == "/etc/apache2/conf-available" ]]; then
            a2enconf "$CONF_NAME" >/dev/null
            ok "Configuração '${CONF_NAME}' habilitada via a2enconf."
        fi
        # Caso exista VirtualHost antigo na raiz de uma instalação anterior, oferece desabilitar
        if [[ -L "/etc/apache2/sites-enabled/api-builder.conf" ]]; then
            if prompt_yes_no "Detectado VirtualHost anterior 'api-builder.conf' em sites-enabled (modo raiz). Deseja desabilitá-lo para usar o subcaminho '${APP_SUBPATH}'?" "S"; then
                a2dissite api-builder.conf >/dev/null
                ok "Site antigo 'api-builder.conf' desabilitado."
            fi
        fi
        if [[ "$SERVER_NAME" == "localhost" && "$HTTP_PORT" == "80" && ! -L "/etc/apache2/sites-enabled/000-default.conf" && -f "/etc/apache2/sites-available/000-default.conf" ]]; then
            if prompt_yes_no "O site padrão '000-default.conf' está desabilitado. Deseja reabilitá-lo para que http://localhost/ e outros projetos funcionem junto com '${APP_SUBPATH}'?" "S"; then
                a2ensite 000-default.conf >/dev/null
                ok "000-default.conf reabilitado."
            fi
        fi
    else
        info "Habilitando mod_rewrite e VirtualHost no Debian..."
        a2enmod rewrite >/dev/null
        SITE_BASENAME="$(basename "$VHOST_FILE")"
        if [[ "$(dirname "$VHOST_FILE")" == "/etc/apache2/sites-available" ]]; then
            a2ensite "$SITE_BASENAME" >/dev/null
            ok "Site '${SITE_BASENAME}' habilitado via a2ensite."
        fi
        if [[ -L "/etc/apache2/conf-enabled/api-builder.conf" ]]; then
            if prompt_yes_no "Detectada configuração Alias anterior 'api-builder.conf' em conf-enabled. Deseja desabilitá-la para usar o modo raiz?" "S"; then
                a2disconf api-builder >/dev/null
                ok "Configuração Alias anterior 'api-builder' desabilitada."
            fi
        fi
        if [[ "$SERVER_NAME" == "localhost" && "$HTTP_PORT" == "80" && -L "/etc/apache2/sites-enabled/000-default.conf" ]]; then
            if prompt_yes_no "O site padrão '000-default.conf' também usa porta 80. Deseja desabilitá-lo para evitar conflito?" "S"; then
                a2dissite 000-default.conf >/dev/null
                ok "000-default.conf desabilitado."
            fi
        fi
    fi
fi

# SELinux (comum no Fedora 44)
if command -v getenforce >/dev/null 2>&1; then
    SELINUX_MODE="$(getenforce 2>/dev/null || echo Disabled)"
    if [[ "$SELINUX_MODE" != "Disabled" ]]; then
        info "SELinux detectado em modo '${SELINUX_MODE}'. Configurando contextos para Apache..."
        if command -v semanage >/dev/null 2>&1; then
            semanage fcontext -a -t httpd_sys_content_t "${INSTALL_DIR}(/.*)?" 2>/dev/null \
                || semanage fcontext -m -t httpd_sys_content_t "${INSTALL_DIR}(/.*)?" 2>/dev/null || true
            semanage fcontext -a -t httpd_sys_content_t "${PUBLIC_DIR}(/.*)?" 2>/dev/null \
                || semanage fcontext -m -t httpd_sys_content_t "${PUBLIC_DIR}(/.*)?" 2>/dev/null || true
            semanage fcontext -a -t httpd_sys_rw_content_t "${STORAGE_DIR}(/.*)?" 2>/dev/null \
                || semanage fcontext -m -t httpd_sys_rw_content_t "${STORAGE_DIR}(/.*)?" 2>/dev/null || true
            if [[ "$ENV_FILE" != "${INSTALL_DIR}/.env" ]]; then
                semanage fcontext -a -t httpd_sys_content_t "${ENV_FILE}" 2>/dev/null \
                    || semanage fcontext -m -t httpd_sys_content_t "${ENV_FILE}" 2>/dev/null || true
                restorecon -v "$ENV_FILE" >/dev/null 2>&1 || true
            fi
            restorecon -Rv "$INSTALL_DIR" "$PUBLIC_DIR" "$STORAGE_DIR" >/dev/null 2>&1 || true
            ok "Contextos SELinux aplicados via semanage + restorecon."
        elif command -v chcon >/dev/null 2>&1; then
            chcon -R -t httpd_sys_content_t "$INSTALL_DIR" "$PUBLIC_DIR" || true
            chcon -R -t httpd_sys_rw_content_t "$STORAGE_DIR" || true
            if [[ "$ENV_FILE" != "${INSTALL_DIR}/.env" ]]; then
                chcon -t httpd_sys_content_t "$ENV_FILE" || true
            fi
            warn "semanage não encontrado; contextos aplicados via chcon (instale policycoreutils-python-utils para persistência)."
        fi

        if command -v setsebool >/dev/null 2>&1; then
            setsebool -P httpd_can_network_connect_db 1 >/dev/null 2>&1 || true
            ok "Booleano SELinux 'httpd_can_network_connect_db' habilitado."
        fi

        if [[ "$HTTP_PORT" != "80" && "$HTTP_PORT" != "443" ]] && command -v semanage >/dev/null 2>&1; then
            semanage port -a -t http_port_t -p tcp "$HTTP_PORT" 2>/dev/null \
                || semanage port -m -t http_port_t -p tcp "$HTTP_PORT" 2>/dev/null || true
            ok "Porta TCP ${HTTP_PORT} liberada para http_port_t no SELinux."
        fi
    fi
fi

# Adiciona entrada em /etc/hosts se ServerName for domínio local customizado
if [[ "$SERVER_NAME" != "localhost" && ! "$SERVER_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    ESCAPED_HOST_REGEX="${SERVER_NAME//./\\.}"
    if ! grep -Eq "(^|[[:space:]])${ESCAPED_HOST_REGEX}([[:space:]]|$)" /etc/hosts; then
        if prompt_yes_no "Deseja adicionar '127.0.0.1 ${SERVER_NAME}' ao arquivo /etc/hosts?" "S"; then
            printf '127.0.0.1\t%s\n' "$SERVER_NAME" >> /etc/hosts
            ok "Entrada '127.0.0.1 ${SERVER_NAME}' adicionada em /etc/hosts."
        fi
    fi
fi

# Testa configuração do Apache antes de recarregar/reiniciar (com rollback seguro em caso de erro)
info "Validando sintaxe da configuração do Apache..."
if ! "${APACHE_TEST_CMD[@]}"; then
    err "A validação da configuração do Apache falhou! Revertendo alteração em '${VHOST_FILE}'..."
    if [[ -n "$VHOST_BACKUP" && -f "$VHOST_BACKUP" ]]; then
        mv -f "$VHOST_BACKUP" "$VHOST_FILE"
        warn "Configuração Apache restaurada a partir do backup."
    else
        if [[ "$DISTRO_FAMILY" == "debian" && "$(dirname "$VHOST_FILE")" == "/etc/apache2/sites-available" ]]; then
            a2dissite "$(basename "$VHOST_FILE")" >/dev/null 2>&1 || true
        elif [[ "$DISTRO_FAMILY" == "debian" && "$(dirname "$VHOST_FILE")" == "/etc/apache2/conf-available" ]]; then
            a2disconf "$(basename "$VHOST_FILE" .conf)" >/dev/null 2>&1 || true
        fi
        rm -f "$VHOST_FILE"
        warn "Configuração Apache recém-criada removida para preservar o Apache existente."
    fi
    exit 1
fi
ok "Configuração do Apache válida."

# Verifica integração PHP no Apache (php-fpm ou mod_php)
if [[ "$DISTRO_FAMILY" == "fedora" ]]; then
    if [[ ! -f /etc/httpd/conf.d/php.conf ]]; then
        warn "Arquivo /etc/httpd/conf.d/php.conf não encontrado. Certifique-se de que o pacote 'php' / 'php-fpm' está instalado para o Apache interpretar .php."
    fi
else
    if ! apache2ctl -M 2>/dev/null | grep -Eq '(php_module|proxy_fcgi_module)'; then
        warn "Nem mod_php nem proxy_fcgi parecem habilitados no Apache. Instale libapache2-mod-php ou habilite php8.4-fpm + proxy_fcgi."
    fi
fi

# Garante PHP-FPM ativo (padrão no Fedora 44 e opcional no Debian 13)
for fpm_svc in php-fpm php8.4-fpm php8.5-fpm; do
    if systemctl list-unit-files "${fpm_svc}.service" 2>/dev/null | grep -q "${fpm_svc}.service"; then
        if systemctl is-enabled --quiet "$fpm_svc" 2>/dev/null || [[ "$DISTRO_FAMILY" == "fedora" ]]; then
            systemctl enable --now "$fpm_svc" >/dev/null 2>&1 || true
            systemctl reload-or-restart "$fpm_svc" >/dev/null 2>&1 || true
            ok "Serviço ${fpm_svc} verificado e ativo."
        fi
    fi
done

systemctl enable --now "$APACHE_SERVICE" >/dev/null 2>&1 || true
systemctl reload-or-restart "$APACHE_SERVICE"
ok "Serviço ${APACHE_SERVICE} recarregado com sucesso."

# ----------------------------------------------------------------------------
# 9. Validação final e instruções para o Passo 4 do README
# ----------------------------------------------------------------------------
section "8/8 — Instalação Concluída!"

INSTALL_TEST_PATH="${APP_SUBPATH}/install"
if command -v curl >/dev/null 2>&1; then
    HTTP_CHECK_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${SERVER_NAME}" "http://127.0.0.1:${HTTP_PORT}${INSTALL_TEST_PATH}" || echo "000")"
    if [[ "$HTTP_CHECK_CODE" == "200" ]]; then
        ok "Verificação HTTP local em ${INSTALL_TEST_PATH} retornou HTTP 200!"
    elif [[ "$HTTP_CHECK_CODE" == "302" && -f "${STORAGE_DIR}/installed.lock" ]]; then
        ok "Verificação HTTP local em ${INSTALL_TEST_PATH} retornou HTTP 302 (sistema já instalado; redirecionando para login)."
    else
        warn "Verificação HTTP local em http://127.0.0.1:${HTTP_PORT}${INSTALL_TEST_PATH} retornou HTTP ${HTTP_CHECK_CODE} (verifique firewall ou configurações na porta ${HTTP_PORT})."
    fi
fi

echo ""
echo "${C_GREEN}${C_BOLD}Ambiente LAMP configurado e pronto para o Passo 4 do README!${C_RESET}"
echo ""
echo "  ${C_BOLD}URL do Assistente de Instalação:${C_RESET} ${C_CYAN}${APP_URL}/install${C_RESET}"
if [[ "$PUBLISH_MODE" == "subpath" ]]; then
    echo "  ${C_BOLD}Modo de Publicação Apache:${C_RESET}       Subcaminho (Alias ${APP_SUBPATH})"
else
    echo "  ${C_BOLD}Modo de Publicação Apache:${C_RESET}       VirtualHost na raiz (ServerName ${SERVER_NAME})"
fi
echo "  ${C_BOLD}Diretório da Aplicação:${C_RESET}          ${INSTALL_DIR}"
echo "  ${C_BOLD}Diretório Público:${C_RESET}               ${PUBLIC_DIR}"
echo "  ${C_BOLD}Storage Interno:${C_RESET}                 ${STORAGE_DIR}"
echo "  ${C_BOLD}Arquivo .env:${C_RESET}                    ${ENV_FILE}"
echo "  ${C_BOLD}Configuração Apache:${C_RESET}             ${VHOST_FILE}"
echo "  ${C_BOLD}Banco Principal:${C_RESET}                 ${DB_NAME} (${DB_HOST}:${DB_PORT})"
echo "  ${C_BOLD}Usuário do Banco:${C_RESET}                ${DB_USER}"
if [[ "$CREATE_NEW_DB_USER" == "true" ]]; then
    echo "  ${C_BOLD}Nota de Segurança:${C_RESET}               A senha de '${DB_USER}' e a APP_ENCRYPTION_KEY foram gravadas apenas em '${ENV_FILE}' (chmod 640)."
fi
echo ""
echo "${C_BOLD}Próximos passos (Passo 4 do README):${C_RESET}"
echo "  1. Abra no navegador: ${C_CYAN}${APP_URL}/install${C_RESET}"
echo "  2. Confirme que todos os diagnósticos de ambiente estão verdes."
echo "  3. Cadastre o primeiro usuário administrador e clique em Instalar."
echo "  4. O assistente aplicará database/install.sql e bloqueará /install automaticamente."
echo ""
