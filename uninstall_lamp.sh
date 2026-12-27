#!/usr/bin/env bash
# ============================================================================
# PHP RESTful API Builder — Desinstalador Interativo para LAMP Local
# Compatível com Fedora 44 e Debian 13 (detecção automática de distribuição)
#
# Execução:
#   sudo bash uninstall_lamp.sh
#   ou diretamente como root:
#   bash uninstall_lamp.sh
#
# Remove configuração do Apache (Alias/VirtualHost), contextos SELinux,
# arquivos instalados da aplicação e, opcionalmente, o banco de dados principal
# e o usuário dedicado no MariaDB/MySQL.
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
TEMP_DIRS=()

cleanup() {
    local f d
    for f in "${TEMP_FILES[@]:-}"; do
        if [[ -n "$f" && -e "$f" ]]; then
            rm -f "$f"
        fi
    done
    for d in "${TEMP_DIRS[@]:-}"; do
        if [[ -n "$d" && -d "$d" ]]; then
            rm -rf "$d"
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
# Prompts interativos seguros e helpers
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
    local default_yn="${2:-N}"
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

normalize_path() {
    local p="$1"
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

sql_escape() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\'/\'\'}"
    printf '%s' "$val"
}

has_dotdot_segment() {
    local p="$1"
    [[ "$p" == ".." || "$p" == "../"* || "$p" == *"/.." || "$p" == *"/../"* ]]
}

canonicalize_path() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath -m -- "$p" 2>/dev/null || normalize_path "$p"
    else
        normalize_path "$p"
    fi
}

is_protected_path() {
    local raw_p canon_p canon_src
    raw_p="$(normalize_path "$1")"
    canon_p="$(normalize_path "$(canonicalize_path "$raw_p")")"
    canon_src="$(normalize_path "$(canonicalize_path "$SOURCE_DIR")")"

    local candidate
    for candidate in "$raw_p" "$canon_p"; do
        case "$candidate" in
            ""|"/"|"/bin"|"/boot"|"/dev"|"/etc"|"/etc/httpd"|"/etc/apache2"|"/home"|"/lib"|"/lib64"|"/media"|"/mnt"|"/opt"|"/proc"|"/root"|"/run"|"/sbin"|"/srv"|"/sys"|"/tmp"|"/usr"|"/var"|"/var/cache"|"/var/lib"|"/var/lib/mysql"|"/var/log"|"/var/www"|"/var/www/html")
                return 0
                ;;
        esac
        # Nunca permite apagar o repositório de origem, nenhum pai dele nem nenhum subdiretório interno dele
        if is_subpath_or_same "$canon_src" "$candidate" || is_subpath_or_same "$candidate" "$canon_src"; then
            return 0
        fi
    done
    return 1
}

is_protected_db_name() {
    case "${1,,}" in
        mysql|information_schema|performance_schema|sys) return 0 ;;
        *) return 1 ;;
    esac
}

is_protected_db_user() {
    case "${1,,}" in
        root|mysql|mariadb|mariadb.sys|debian-sys-maint|mysql.sys|mysql.session|mysql.infoschema)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# Lê uma chave específica de um arquivo .env sem executar shell (usa EnvLoader se disponível)
read_env_key() {
    local env_path="$1"
    local key_name="$2"
    if [[ ! -r "$env_path" ]]; then
        return 0
    fi

    if command -v php >/dev/null 2>&1; then
        local loader_path=""
        if [[ -r "${SOURCE_DIR}/app/Core/EnvLoader.php" ]]; then
            loader_path="${SOURCE_DIR}/app/Core/EnvLoader.php"
        elif [[ -r "${INSTALL_DIR:-}/app/Core/EnvLoader.php" ]]; then
            loader_path="${INSTALL_DIR}/app/Core/EnvLoader.php"
        fi

        if [[ -n "$loader_path" ]]; then
            PHP_ENV_LOADER="$loader_path" PHP_ENV_FILE="$env_path" PHP_ENV_KEY="$key_name" php -r '
                require_once (string) getenv("PHP_ENV_LOADER");
                $loader = new App\Core\EnvLoader();
                $env = $loader->loadIfExists((string) getenv("PHP_ENV_FILE"));
                $key = (string) getenv("PHP_ENV_KEY");
                if (array_key_exists($key, $env)) {
                    echo $env[$key];
                }
            ' 2>/dev/null || true
            return 0
        fi
    fi

    # Fallback simples caso PHP/EnvLoader não esteja acessível
    local line val
    line="$(grep -E "^[[:space:]]*${key_name}[[:space:]]*=" "$env_path" 2>/dev/null | tail -n 1 || true)"
    if [[ -n "$line" ]]; then
        val="${line#*=}"
        val="$(printf '%s' "$val" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^"(.*)"$/\1/; s/^'\''(.*)'\''$/\1/')"
        printf '%s' "$val"
    fi
}

make_db_cnf() {
    local out_var="$1"
    local user="$2"
    local pass="$3"
    local host="$4"
    local port="$5"
    local use_socket="${6:-false}"
    local tmp_cnf
    tmp_cnf="$(mktemp /tmp/api_builder_uninstall_db.XXXXXX)"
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

# ----------------------------------------------------------------------------
# 1. Verificação de privilégios (root / sudo) e origem do projeto
# ----------------------------------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
    err "Este script precisa ser executado como root ou com sudo."
    echo "Exemplo: sudo bash uninstall_lamp.sh"
    exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$SCRIPT_DIR"

SUMMARY_REMOVED=()
SUMMARY_KEPT=()

section "PHP RESTful API Builder — Desinstalador LAMP Local"
if [[ -n "${SUDO_USER:-}" ]]; then
    info "Executando via sudo pelo usuário: ${SUDO_USER}"
else
    info "Executando diretamente como root."
fi
warn "Este assistente removerá configurações do Apache, arquivos da aplicação e (opcionalmente) o banco principal."
echo "Nenhuma ação destrutiva será executada sem sua confirmação explícita."

# ----------------------------------------------------------------------------
# 2. Detecção automática da distribuição (Fedora 44 / Debian 13)
# ----------------------------------------------------------------------------
section "1/6 — Detecção do Sistema Operacional"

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
    echo "  1) Fedora 44 (httpd, /etc/httpd/conf.d, SELinux)"
    echo "  2) Debian 13 (apache2, /etc/apache2/sites-available e conf-available)"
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
    APACHE_VHOST_DIR="/etc/httpd/conf.d"
    APACHE_CONF_DIR="/etc/httpd/conf.d"
    APACHE_TEST_CMD=("httpd" "-t")
    ok "Sistema detectado: ${OS_PRETTY} (perfil Fedora)"
else
    APACHE_SERVICE="apache2"
    APACHE_VHOST_DIR="/etc/apache2/sites-available"
    APACHE_CONF_DIR="/etc/apache2/conf-available"
    APACHE_TEST_CMD=("apache2ctl" "configtest")
    ok "Sistema detectado: ${OS_PRETTY} (perfil Debian)"
fi

# ----------------------------------------------------------------------------
# 3. Localização dos caminhos instalados e leitura segura do .env
# ----------------------------------------------------------------------------
section "2/6 — Caminhos da Instalação Existente"

while true; do
    INSTALL_DIR="$(normalize_path "$(prompt_default "Diretório raiz onde a aplicação foi instalada" "/var/www/restful_api_php")")"
    if [[ "$INSTALL_DIR" != /* || "$INSTALL_DIR" == "/" || "$INSTALL_DIR" == *\"* ]] || has_dotdot_segment "$INSTALL_DIR"; then
        warn "Informe um caminho absoluto válido sem '..' (ex.: /var/www/restful_api_php)."
        continue
    fi
    break
done

IN_PLACE_INSTALL="false"
CANON_INSTALL_DIR="$(normalize_path "$(canonicalize_path "$INSTALL_DIR")")"
CANON_SOURCE_DIR="$(normalize_path "$(canonicalize_path "$SOURCE_DIR")")"
if is_subpath_or_same "$CANON_SOURCE_DIR" "$CANON_INSTALL_DIR" || is_subpath_or_same "$CANON_INSTALL_DIR" "$CANON_SOURCE_DIR"; then
    IN_PLACE_INSTALL="true"
    warn "O caminho '${INSTALL_DIR}' coincide com (ou intercepta) o diretório de origem do projeto ('${SOURCE_DIR}')."
    warn "Por segurança, o código-fonte do repositório NÃO será apagado (apenas configurações Apache, artefatos e banco opcional)."
fi

DEFAULT_PUBLIC_DIR="${INSTALL_DIR}/public_html"
DEFAULT_STORAGE_DIR="${INSTALL_DIR}/storage"
DEFAULT_ENV_FILE="${INSTALL_DIR}/.env"

if [[ -L "${INSTALL_DIR}/storage" ]]; then
    RESOLVED_STORAGE="$(readlink -f "${INSTALL_DIR}/storage" 2>/dev/null || true)"
    if [[ -n "$RESOLVED_STORAGE" ]]; then
        DEFAULT_STORAGE_DIR="$(normalize_path "$RESOLVED_STORAGE")"
    fi
fi

if [[ -L "${INSTALL_DIR}/.env" ]]; then
    RESOLVED_ENV="$(readlink -f "${INSTALL_DIR}/.env" 2>/dev/null || true)"
    if [[ -n "$RESOLVED_ENV" ]]; then
        DEFAULT_ENV_FILE="$(normalize_path "$RESOLVED_ENV")"
    fi
fi

while true; do
    PUBLIC_DIR="$(normalize_path "$(prompt_default "Diretório público instalado (DocumentRoot / Alias)" "$DEFAULT_PUBLIC_DIR")")"
    if [[ "$PUBLIC_DIR" != /* || "$PUBLIC_DIR" == "/" || "$PUBLIC_DIR" == *\"* ]] || has_dotdot_segment "$PUBLIC_DIR"; then
        warn "Informe um caminho absoluto válido sem '..'."
        continue
    fi
    break
done

while true; do
    STORAGE_DIR="$(normalize_path "$(prompt_default "Diretório de armazenamento interno (storage)" "$DEFAULT_STORAGE_DIR")")"
    if [[ "$STORAGE_DIR" != /* || "$STORAGE_DIR" == "/" || "$STORAGE_DIR" == *\"* ]] || has_dotdot_segment "$STORAGE_DIR"; then
        warn "Informe um caminho absoluto válido sem '..'."
        continue
    fi
    break
done

while true; do
    ENV_FILE="$(normalize_path "$(prompt_default "Caminho completo do arquivo .env" "$DEFAULT_ENV_FILE")")"
    if [[ "$ENV_FILE" != /* || "$ENV_FILE" == "/" || "$ENV_FILE" == *\"* ]] || has_dotdot_segment "$ENV_FILE"; then
        warn "Informe um caminho absoluto válido sem '..'."
        continue
    fi
    break
done

# Extrai metadados do .env (se existir) antes de qualquer remoção
ENV_APP_URL=""
ENV_DB_HOST="127.0.0.1"
ENV_DB_PORT="3306"
ENV_DB_NAME="api_builder_db"
ENV_DB_USER="api_builder_user"

if [[ -r "$ENV_FILE" ]]; then
    info "Lendo configurações atuais de '${ENV_FILE}' para pré-preencher a desinstalação..."
    v="$(read_env_key "$ENV_FILE" "APP_URL")"
    [[ -n "$v" ]] && ENV_APP_URL="$v"
    v="$(read_env_key "$ENV_FILE" "DB_HOST")"
    [[ -n "$v" ]] && ENV_DB_HOST="$v"
    v="$(read_env_key "$ENV_FILE" "DB_PORT")"
    [[ -n "$v" ]] && ENV_DB_PORT="$v"
    v="$(read_env_key "$ENV_FILE" "DB_NAME")"
    [[ -n "$v" ]] && ENV_DB_NAME="$v"
    v="$(read_env_key "$ENV_FILE" "DB_USER")"
    [[ -n "$v" ]] && ENV_DB_USER="$v"
    ok "Metadados detectados — APP_URL: ${ENV_APP_URL:-<não definido>} | DB: ${ENV_DB_NAME} (${ENV_DB_HOST}:${ENV_DB_PORT}) | Usuário DB: ${ENV_DB_USER}"
else
    warn "Arquivo '${ENV_FILE}' não encontrado; você poderá informar os dados manualmente caso queira remover o banco."
fi

# Detecta arquivos de configuração do Apache relacionados à aplicação
APACHE_CONF_CANDIDATES=()
if [[ "$DISTRO_FAMILY" == "fedora" ]]; then
    [[ -f "${APACHE_CONF_DIR}/api-builder.conf" ]] && APACHE_CONF_CANDIDATES+=("${APACHE_CONF_DIR}/api-builder.conf")
else
    [[ -f "${APACHE_CONF_DIR}/api-builder.conf" ]] && APACHE_CONF_CANDIDATES+=("${APACHE_CONF_DIR}/api-builder.conf")
    [[ -f "${APACHE_VHOST_DIR}/api-builder.conf" ]] && APACHE_CONF_CANDIDATES+=("${APACHE_VHOST_DIR}/api-builder.conf")
fi

echo ""
info "Resumo detectado:"
echo "  - Raiz da App:       ${INSTALL_DIR} ($( [[ -e "$INSTALL_DIR" ]] && echo "existe" || echo "não encontrado" ))"
echo "  - Diretório Público: ${PUBLIC_DIR} ($( [[ -e "$PUBLIC_DIR" ]] && echo "existe" || echo "não encontrado" ))"
echo "  - Storage Interno:   ${STORAGE_DIR} ($( [[ -e "$STORAGE_DIR" ]] && echo "existe" || echo "não encontrado" ))"
echo "  - Arquivo .env:      ${ENV_FILE} ($( [[ -e "$ENV_FILE" ]] && echo "existe" || echo "não encontrado" ))"
if [[ ${#APACHE_CONF_CANDIDATES[@]} -gt 0 ]]; then
    echo "  - Configs Apache:    ${APACHE_CONF_CANDIDATES[*]}"
else
    echo "  - Configs Apache:    nenhum arquivo padrão 'api-builder.conf' encontrado"
fi

if ! prompt_yes_no "Deseja continuar com a desinstalação usando estes dados?" "S"; then
    err "Desinstalação cancelada pelo usuário."
    exit 1
fi

# ----------------------------------------------------------------------------
# 4. Remoção da configuração do Apache, SELinux e /etc/hosts
# ----------------------------------------------------------------------------
section "3/6 — Remoção da Configuração do Apache, SELinux e /etc/hosts"

while true; do
    CUSTOM_APACHE_CONF="$(prompt_default "Outro arquivo .conf do Apache para remover (deixe vazio se não houver)" "")"
    if [[ -z "$CUSTOM_APACHE_CONF" ]]; then
        break
    fi
    CUSTOM_APACHE_CONF="$(normalize_path "$CUSTOM_APACHE_CONF")"
    if [[ "$CUSTOM_APACHE_CONF" != /* || "$CUSTOM_APACHE_CONF" != *.conf ]] || has_dotdot_segment "$CUSTOM_APACHE_CONF"; then
        warn "Informe um caminho absoluto válido terminando em '.conf' (sem '..'), ou deixe vazio para pular."
        continue
    fi
    if [[ ! -f "$CUSTOM_APACHE_CONF" ]]; then
        warn "Arquivo '${CUSTOM_APACHE_CONF}' não encontrado. Tente novamente ou deixe vazio para pular."
        continue
    fi
    APACHE_CONF_CANDIDATES+=("$CUSTOM_APACHE_CONF")
    break
done

# Remove duplicatas mantendo ordem
UNIQUE_APACHE_CONFS=()
for c in "${APACHE_CONF_CANDIDATES[@]:-}"; do
    [[ -z "$c" ]] && continue
    already="false"
    for u in "${UNIQUE_APACHE_CONFS[@]:-}"; do
        if [[ "$u" == "$c" ]]; then
            already="true"
            break
        fi
    done
    if [[ "$already" == "false" ]]; then
        UNIQUE_APACHE_CONFS+=("$c")
    fi
done

APACHE_MODIFIED="false"
ROLLBACK_DIR="$(mktemp -d /tmp/api_builder_apache_rb.XXXXXX)"
TEMP_DIRS+=("$ROLLBACK_DIR")
ROLLBACK_ENTRIES=()

if [[ ${#UNIQUE_APACHE_CONFS[@]} -gt 0 ]]; then
    for conf_file in "${UNIQUE_APACHE_CONFS[@]}"; do
        if prompt_yes_no "Remover a configuração do Apache '${conf_file}'?" "S"; then
            conf_dir="$(dirname "$conf_file")"
            conf_base="$(basename "$conf_file")"
            conf_name="${conf_base%.conf}"
            stash_file="${ROLLBACK_DIR}/$(printf '%s' "$conf_file" | tr '/' '_')"
            cp -a "$conf_file" "$stash_file"

            was_enabled_site="false"
            was_enabled_conf="false"
            if [[ "$DISTRO_FAMILY" == "debian" ]]; then
                if [[ "$conf_dir" == "/etc/apache2/sites-available" && -L "/etc/apache2/sites-enabled/${conf_base}" ]]; then
                    was_enabled_site="true"
                    a2dissite "$conf_base" >/dev/null || true
                    ok "Site '${conf_base}' desabilitado via a2dissite."
                elif [[ "$conf_dir" == "/etc/apache2/conf-available" && -L "/etc/apache2/conf-enabled/${conf_base}" ]]; then
                    was_enabled_conf="true"
                    a2disconf "$conf_name" >/dev/null || true
                    ok "Configuração '${conf_name}' desabilitada via a2disconf."
                fi
            fi

            rm -f "$conf_file"
            ok "Arquivo '${conf_file}' removido."
            SUMMARY_REMOVED+=("Apache config: ${conf_file}")
            ROLLBACK_ENTRIES+=("${conf_file}|${stash_file}|${was_enabled_site}|${was_enabled_conf}")
            APACHE_MODIFIED="true"

            # Verifica backups *.bak.* do mesmo arquivo
            shopt -s nullglob
            bak_matches=("${conf_file}.bak."*)
            shopt -u nullglob
            if [[ ${#bak_matches[@]} -gt 0 ]]; then
                if prompt_yes_no "Encontrados ${#bak_matches[@]} backup(s) antigos ('${conf_file}.bak.*'). Deseja removê-los também?" "S"; then
                    rm -f "${bak_matches[@]}"
                    ok "Backups de '${conf_base}' removidos."
                    SUMMARY_REMOVED+=("Backups Apache: ${conf_file}.bak.*")
                fi
            fi
        else
            SUMMARY_KEPT+=("Apache config: ${conf_file}")
        fi
    done
else
    info "Nenhuma configuração Apache selecionada para remoção."
fi

# No Debian, oferece reabilitar 000-default.conf caso tenha sido desabilitado na instalação
REENABLED_DEFAULT_SITE="false"
if [[ "$DISTRO_FAMILY" == "debian" && ! -L "/etc/apache2/sites-enabled/000-default.conf" && -f "/etc/apache2/sites-available/000-default.conf" ]]; then
    if prompt_yes_no "O site padrão '000-default.conf' do Apache está desabilitado. Deseja reabilitá-lo agora?" "S"; then
        a2ensite 000-default.conf >/dev/null
        ok "Site padrão '000-default.conf' reabilitado."
        REENABLED_DEFAULT_SITE="true"
        APACHE_MODIFIED="true"
    fi
fi

# Valida sintaxe e recarrega o Apache (com rollback automático em caso de falha)
if [[ "$APACHE_MODIFIED" == "true" ]] && command -v "${APACHE_TEST_CMD[0]}" >/dev/null 2>&1; then
    info "Validando sintaxe da configuração do Apache..."
    if ! "${APACHE_TEST_CMD[@]}"; then
        err "A validação do Apache falhou após remover a configuração! Revertendo alterações no Apache..."
        if [[ "$REENABLED_DEFAULT_SITE" == "true" ]]; then
            a2dissite 000-default.conf >/dev/null 2>&1 || true
        fi
        for entry in "${ROLLBACK_ENTRIES[@]:-}"; do
            IFS='|' read -r orig_file stash_file was_site was_conf <<< "$entry"
            if [[ -f "$stash_file" ]]; then
                cp -a "$stash_file" "$orig_file"
                if [[ "$was_site" == "true" ]]; then
                    a2ensite "$(basename "$orig_file")" >/dev/null 2>&1 || true
                elif [[ "$was_conf" == "true" ]]; then
                    a2enconf "$(basename "$orig_file" .conf)" >/dev/null 2>&1 || true
                fi
            fi
        done
        warn "Configurações do Apache restauradas para preservar o serviço."
        exit 1
    fi
    ok "Configuração do Apache válida."

    if systemctl is-active --quiet "$APACHE_SERVICE" 2>/dev/null; then
        systemctl reload-or-restart "$APACHE_SERVICE"
        ok "Serviço ${APACHE_SERVICE} recarregado com sucesso."
    fi
fi

# Remoção opcional de entrada customizada em /etc/hosts
APP_HOST=""
if [[ -n "$ENV_APP_URL" ]] && command -v php >/dev/null 2>&1; then
    APP_HOST="$(PHP_APP_URL="$ENV_APP_URL" php -r '$h = parse_url((string) getenv("PHP_APP_URL"), PHP_URL_HOST); echo is_string($h) ? $h : "";' 2>/dev/null || true)"
fi

if [[ -n "$APP_HOST" && "$APP_HOST" != "localhost" && ! "$APP_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$APP_HOST" != *:* ]]; then
    ESCAPED_HOST_REGEX="${APP_HOST//./\\.}"
    if grep -Eq "^[[:space:]]*127\.0\.0\.1[[:space:]]+${ESCAPED_HOST_REGEX}[[:space:]]*$" /etc/hosts; then
        if prompt_yes_no "Encontrada entrada '127.0.0.1 ${APP_HOST}' em /etc/hosts. Deseja removê-la?" "S"; then
            HOSTS_BAK="/etc/hosts.bak.$(date +%Y%m%d%H%M%S)"
            cp -a /etc/hosts "$HOSTS_BAK"
            TMP_HOSTS="$(mktemp /tmp/api_builder_hosts.XXXXXX)"
            TEMP_FILES+=("$TMP_HOSTS")
            grep -Ev "^[[:space:]]*127\.0\.0\.1[[:space:]]+${ESCAPED_HOST_REGEX}[[:space:]]*$" /etc/hosts > "$TMP_HOSTS" || true
            if [[ -s "$TMP_HOSTS" ]]; then
                cat "$TMP_HOSTS" > /etc/hosts
                ok "Entrada '127.0.0.1 ${APP_HOST}' removida de /etc/hosts (backup salvo em ${HOSTS_BAK})."
                SUMMARY_REMOVED+=("/etc/hosts: 127.0.0.1 ${APP_HOST}")
            else
                warn "Resultado inesperado ao filtrar /etc/hosts (arquivo ficaria vazio); /etc/hosts foi preservado."
                SUMMARY_KEPT+=("/etc/hosts: 127.0.0.1 ${APP_HOST}")
            fi
        else
            SUMMARY_KEPT+=("/etc/hosts: 127.0.0.1 ${APP_HOST}")
        fi
    fi
fi

# Limpeza opcional de regras persistentes do SELinux (Fedora)
if command -v getenforce >/dev/null 2>&1 && command -v semanage >/dev/null 2>&1; then
    SELINUX_MODE="$(getenforce 2>/dev/null || echo Disabled)"
    if [[ "$SELINUX_MODE" != "Disabled" ]]; then
        if prompt_yes_no "SELinux ativo (${SELINUX_MODE}). Deseja remover contextos fcontext adicionados para os diretórios da aplicação?" "S"; then
            semanage fcontext -d "${INSTALL_DIR}(/.*)?" 2>/dev/null || true
            semanage fcontext -d "${PUBLIC_DIR}(/.*)?" 2>/dev/null || true
            semanage fcontext -d "${STORAGE_DIR}(/.*)?" 2>/dev/null || true
            if [[ "$ENV_FILE" != "${INSTALL_DIR}/.env" ]]; then
                semanage fcontext -d "${ENV_FILE}" 2>/dev/null || true
            fi
            ok "Regras persistentes de fcontext do SELinux verificadas/removidas."
            SUMMARY_REMOVED+=("Regras SELinux fcontext dos diretórios da aplicação")
        fi
    fi
fi

# ----------------------------------------------------------------------------
# 5. Remoção OPCIONAL do Banco de Dados Principal e Usuário Dedicado
# ----------------------------------------------------------------------------
section "4/6 — Banco de Dados Principal (Opcional)"

info "Nota: bancos exclusivos das APIs dos usuários (cadastrados em api_databases) NÃO são removidos por este script."
if prompt_yes_no "Deseja também remover o banco de dados principal da aplicação no MariaDB/MySQL?" "N"; then
    DB_CLI=""
    if command -v mariadb >/dev/null 2>&1; then
        DB_CLI="mariadb"
    elif command -v mysql >/dev/null 2>&1; then
        DB_CLI="mysql"
    fi

    if [[ -z "$DB_CLI" ]]; then
        warn "Cliente MariaDB/MySQL (mariadb ou mysql) não encontrado. Pulando remoção do banco de dados."
        SUMMARY_KEPT+=("Banco de dados (cliente mariadb/mysql ausente)")
    else
        DB_HOST="$(prompt_default "Host do MariaDB/MySQL (DB_HOST)" "$ENV_DB_HOST")"
        while true; do
            DB_PORT="$(prompt_default "Porta do MariaDB/MySQL (DB_PORT)" "$ENV_DB_PORT")"
            if [[ "$DB_PORT" =~ ^[0-9]+$ ]] && (( DB_PORT >= 1 && DB_PORT <= 65535 )); then
                break
            fi
            warn "Informe uma porta TCP válida entre 1 e 65535."
        done

        while true; do
            DB_NAME="$(prompt_default "Nome do banco principal a remover (DB_NAME)" "$ENV_DB_NAME")"
            if [[ ! "$DB_NAME" =~ ^[a-zA-Z0-9_]{1,64}$ ]]; then
                warn "Nome de banco inválido. Use apenas letras, números e sublinhado (1 a 64 caracteres)."
                continue
            fi
            if is_protected_db_name "$DB_NAME"; then
                warn "Por segurança, o banco de sistema '${DB_NAME}' NÃO pode ser removido por este script."
                continue
            fi
            break
        done

        ADMIN_DB_CNF=""
        info "Verificando acesso administrativo ao MariaDB/MySQL..."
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
                warn "Não foi possível conectar com '${DB_ADMIN_USER}' em ${DB_HOST}:${DB_PORT}."
                if ! prompt_yes_no "Deseja tentar novamente?" "S"; then
                    break
                fi
            done
        fi

        if [[ -n "$ADMIN_DB_CNF" ]]; then
            ESC_DB_NAME="$(sql_escape "$DB_NAME")"
            DB_QUERY_OUT=""
            if DB_QUERY_OUT="$(run_db_admin_sql "$ADMIN_DB_CNF" "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '${ESC_DB_NAME}';" 2>&1)"; then
                DB_EXISTS="$(printf '%s\n' "$DB_QUERY_OUT" | tail -n +2 | tr -d '\r')"
                if [[ "$DB_EXISTS" == "$DB_NAME" ]]; then
                    warn "ATENÇÃO: Esta ação apagará PERMANENTEMENTE o banco '${DB_NAME}' e todas as suas tabelas!"
                    read -r -p "${C_RED}${C_BOLD}Digite exatamente '${DB_NAME}' para confirmar o DROP DATABASE${C_RESET}: " CONFIRM_DB_NAME
                    if [[ "$CONFIRM_DB_NAME" == "$DB_NAME" ]]; then
                        run_db_admin_sql "$ADMIN_DB_CNF" "DROP DATABASE IF EXISTS \`${DB_NAME}\`;"
                        ok "Banco de dados '${DB_NAME}' removido com sucesso."
                        SUMMARY_REMOVED+=("Banco de dados: ${DB_NAME} (${DB_HOST}:${DB_PORT})")
                    else
                        warn "Confirmação não correspondeu a '${DB_NAME}'. Banco preservado."
                        SUMMARY_KEPT+=("Banco de dados: ${DB_NAME}")
                    fi
                else
                    info "O banco '${DB_NAME}' não existe no servidor ${DB_HOST}:${DB_PORT}."
                fi
            else
                warn "Não foi possível consultar information_schema.SCHEMATA (${DB_QUERY_OUT}). Banco preservado."
                SUMMARY_KEPT+=("Banco de dados: ${DB_NAME}")
            fi

            # Remoção opcional do usuário dedicado no MariaDB/MySQL
            if prompt_yes_no "Deseja remover também o usuário dedicado do banco no MariaDB/MySQL?" "N"; then
                while true; do
                    DB_USER="$(prompt_default "Nome do usuário dedicado a remover (DB_USER)" "$ENV_DB_USER")"
                    if [[ ! "$DB_USER" =~ ^[a-zA-Z0-9_]{1,32}$ ]]; then
                        warn "Nome de usuário inválido (1 a 32 caracteres: letras, números e sublinhado)."
                        continue
                    fi
                    if is_protected_db_user "$DB_USER"; then
                        warn "Por segurança, o usuário de sistema '${DB_USER}' NÃO pode ser removido por este script."
                        DB_USER=""
                        break
                    fi
                    break
                done

                if [[ -n "$DB_USER" ]]; then
                    ESC_DB_USER="$(sql_escape "$DB_USER")"
                    USER_QUERY_OUT=""
                    if USER_QUERY_OUT="$(run_db_admin_sql "$ADMIN_DB_CNF" "SELECT Host FROM mysql.user WHERE User = '${ESC_DB_USER}';" 2>&1)"; then
                        USER_HOSTS_RAW="$(printf '%s\n' "$USER_QUERY_OUT" | tail -n +2 | tr -d '\r')"
                        if [[ -n "$USER_HOSTS_RAW" ]]; then
                            echo "Contas encontradas para '${DB_USER}':"
                            while IFS= read -r host_entry; do
                                [[ -z "$host_entry" ]] && continue
                                echo "  - '${DB_USER}'@'${host_entry}'"
                            done <<< "$USER_HOSTS_RAW"

                            if prompt_yes_no "Confirma a exclusão permanente das contas acima para '${DB_USER}'?" "N"; then
                                SQL_DROP_USERS=""
                                while IFS= read -r host_entry; do
                                    [[ -z "$host_entry" ]] && continue
                                    esc_h="$(sql_escape "$host_entry")"
                                    SQL_DROP_USERS+="DROP USER IF EXISTS '${ESC_DB_USER}'@'${esc_h}';"
                                done <<< "$USER_HOSTS_RAW"
                                SQL_DROP_USERS+="FLUSH PRIVILEGES;"
                                run_db_admin_sql "$ADMIN_DB_CNF" "$SQL_DROP_USERS"
                                ok "Usuário '${DB_USER}' removido com sucesso."
                                SUMMARY_REMOVED+=("Usuário de banco: ${DB_USER}")
                            else
                                SUMMARY_KEPT+=("Usuário de banco: ${DB_USER}")
                            fi
                        else
                            info "Nenhum usuário '${DB_USER}' encontrado em mysql.user."
                        fi
                    else
                        warn "Não foi possível consultar mysql.user (verifique privilégios administrativos): ${USER_QUERY_OUT}"
                        SUMMARY_KEPT+=("Usuário de banco: ${DB_USER}")
                    fi
                fi
            else
                SUMMARY_KEPT+=("Usuário de banco: ${ENV_DB_USER}")
            fi
        else
            warn "Sem acesso administrativo ao banco; banco de dados preservado."
            SUMMARY_KEPT+=("Banco de dados: ${DB_NAME}")
        fi
    fi
else
    info "Banco de dados preservado conforme solicitado."
    SUMMARY_KEPT+=("Banco de dados principal (${ENV_DB_NAME})")
fi

# ----------------------------------------------------------------------------
# 6. Remoção dos arquivos da aplicação instalados
# ----------------------------------------------------------------------------
section "5/6 — Remoção dos Arquivos da Aplicação"

if [[ "$IN_PLACE_INSTALL" == "true" ]]; then
    warn "Instalação no diretório de origem ('${SOURCE_DIR}') detectada — o código-fonte será preservado."
    SUMMARY_KEPT+=("Código-fonte do projeto: ${SOURCE_DIR}")

    if [[ -f "${STORAGE_DIR}/installed.lock" ]]; then
        if prompt_yes_no "Deseja remover '${STORAGE_DIR}/installed.lock'?" "S"; then
            rm -f "${STORAGE_DIR}/installed.lock"
            ok "'${STORAGE_DIR}/installed.lock' removido."
            SUMMARY_REMOVED+=("${STORAGE_DIR}/installed.lock")
        else
            SUMMARY_KEPT+=("${STORAGE_DIR}/installed.lock")
        fi
    fi

    if [[ -f "$ENV_FILE" ]]; then
        if prompt_yes_no "Deseja remover o arquivo '${ENV_FILE}'?" "N"; then
            rm -f "$ENV_FILE"
            ok "'${ENV_FILE}' removido."
            SUMMARY_REMOVED+=("${ENV_FILE}")
        else
            SUMMARY_KEPT+=("${ENV_FILE}")
        fi
    fi
else
    # Trata separadamente arquivos/diretórios que ficaram fora de INSTALL_DIR
    if [[ -f "$ENV_FILE" || -L "$ENV_FILE" ]]; then
        if ! is_subpath_or_same "$ENV_FILE" "$INSTALL_DIR"; then
            if is_protected_path "$ENV_FILE"; then
                warn "Caminho protegido '${ENV_FILE}' não será removido."
                SUMMARY_KEPT+=("Arquivo .env (protegido): ${ENV_FILE}")
            elif prompt_yes_no "Deseja remover o arquivo .env externo '${ENV_FILE}'?" "S"; then
                rm -f "$ENV_FILE"
                ok "Arquivo '${ENV_FILE}' removido."
                SUMMARY_REMOVED+=("Arquivo .env: ${ENV_FILE}")

                shopt -s nullglob
                env_bak_matches=("${ENV_FILE}.bak."*)
                shopt -u nullglob
                if [[ ${#env_bak_matches[@]} -gt 0 ]]; then
                    if prompt_yes_no "Encontrados ${#env_bak_matches[@]} backup(s) antigos ('${ENV_FILE}.bak.*'). Deseja removê-los?" "S"; then
                        rm -f "${env_bak_matches[@]}"
                        ok "Backups de '${ENV_FILE}' removidos."
                        SUMMARY_REMOVED+=("Backups .env: ${ENV_FILE}.bak.*")
                    fi
                fi
            else
                SUMMARY_KEPT+=("Arquivo .env: ${ENV_FILE}")
            fi
        fi
    fi

    if [[ -d "$STORAGE_DIR" ]] && ! is_subpath_or_same "$STORAGE_DIR" "$INSTALL_DIR"; then
        if is_protected_path "$STORAGE_DIR"; then
            warn "Caminho protegido '${STORAGE_DIR}' não será removido."
            SUMMARY_KEPT+=("Storage (protegido): ${STORAGE_DIR}")
        elif prompt_yes_no "Deseja remover o diretório storage externo '${STORAGE_DIR}' (logs e scripts salvos)?" "S"; then
            rm -rf "$STORAGE_DIR"
            ok "Diretório '${STORAGE_DIR}' removido."
            SUMMARY_REMOVED+=("Storage: ${STORAGE_DIR}")
        else
            SUMMARY_KEPT+=("Storage: ${STORAGE_DIR}")
        fi
    fi

    if [[ -d "$PUBLIC_DIR" ]] && ! is_subpath_or_same "$PUBLIC_DIR" "$INSTALL_DIR"; then
        if is_protected_path "$PUBLIC_DIR"; then
            warn "Caminho protegido '${PUBLIC_DIR}' não será removido."
            SUMMARY_KEPT+=("Diretório público (protegido): ${PUBLIC_DIR}")
        elif prompt_yes_no "Deseja remover o diretório público externo '${PUBLIC_DIR}'?" "S"; then
            rm -rf "$PUBLIC_DIR"
            ok "Diretório '${PUBLIC_DIR}' removido."
            SUMMARY_REMOVED+=("Diretório público: ${PUBLIC_DIR}")
        else
            SUMMARY_KEPT+=("Diretório público: ${PUBLIC_DIR}")
        fi
    fi

    if [[ -d "$INSTALL_DIR" ]]; then
        if is_protected_path "$INSTALL_DIR"; then
            warn "Por segurança, o diretório protegido '${INSTALL_DIR}' não pode ser removido automaticamente."
            SUMMARY_KEPT+=("Diretório raiz (protegido): ${INSTALL_DIR}")
        else
            if prompt_yes_no "Deseja remover o diretório instalado da aplicação '${INSTALL_DIR}'?" "S"; then
                if [[ -d "${INSTALL_DIR}/storage" && ! -L "${INSTALL_DIR}/storage" ]]; then
                    if prompt_yes_no "Deseja salvar um backup compactado de '${INSTALL_DIR}/storage' em /tmp antes de apagar?" "N"; then
                        STORAGE_TAR="/tmp/api-builder-storage-backup-$(date +%Y%m%d%H%M%S).tar.gz"
                        tar -czf "$STORAGE_TAR" -C "$INSTALL_DIR" storage
                        chmod 600 "$STORAGE_TAR"
                        ok "Backup de storage salvo em: ${STORAGE_TAR}"
                        SUMMARY_KEPT+=("Backup storage: ${STORAGE_TAR}")
                    fi
                fi
                rm -rf "$INSTALL_DIR"
                ok "Diretório '${INSTALL_DIR}' removido com sucesso."
                SUMMARY_REMOVED+=("Diretório da aplicação: ${INSTALL_DIR}")
            else
                SUMMARY_KEPT+=("Diretório da aplicação: ${INSTALL_DIR}")
            fi
        fi
    else
        info "Diretório '${INSTALL_DIR}' não existe; nada a remover."
    fi
fi

# ----------------------------------------------------------------------------
# 7. Resumo Final
# ----------------------------------------------------------------------------
section "6/6 — Desinstalação Concluída!"

echo ""
echo "${C_GREEN}${C_BOLD}Resumo da Operação:${C_RESET}"
echo ""
echo "  ${C_BOLD}Itens removidos:${C_RESET}"
if [[ ${#SUMMARY_REMOVED[@]} -eq 0 ]]; then
    echo "    - (nenhum item removido)"
else
    for item in "${SUMMARY_REMOVED[@]}"; do
        echo "    - ${item}"
    done
fi

echo ""
echo "  ${C_BOLD}Itens preservados / não removidos:${C_RESET}"
if [[ ${#SUMMARY_KEPT[@]} -eq 0 ]]; then
    echo "    - (nenhum)"
else
    for item in "${SUMMARY_KEPT[@]}"; do
        echo "    - ${item}"
    done
fi
echo ""
