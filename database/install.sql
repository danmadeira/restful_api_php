-- ============================================================================
-- PHP RESTful API Builder — Schema Principal (API_BUILDER_DB)
-- Compatível com MariaDB 10.6+ / MySQL 8.0+
-- Padrão: InnoDB, utf8mb4_unicode_ci, chaves estrangeiras e índices explícitos
-- ============================================================================

SET NAMES utf8mb4;
SET time_zone = '+00:00';
SET foreign_key_checks = 1;

-- 1. Usuários do painel administrativo
CREATE TABLE IF NOT EXISTS `users` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(120) NOT NULL,
    `username` VARCHAR(64) NOT NULL,
    `email` VARCHAR(191) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `role` ENUM('admin', 'developer', 'viewer') NOT NULL DEFAULT 'viewer',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_users_username` (`username`),
    UNIQUE KEY `uk_users_email` (`email`),
    KEY `idx_users_role_active` (`role`, `is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Contas/Clientes OAuth2 para consumo das APIs
CREATE TABLE IF NOT EXISTS `oauth_clients` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `client_id` VARCHAR(80) NOT NULL,
    `client_secret_hash` VARCHAR(255) NOT NULL,
    `name` VARCHAR(120) NOT NULL,
    `scopes` VARCHAR(255) NOT NULL DEFAULT 'read',
    `grant_types` VARCHAR(120) NOT NULL DEFAULT 'client_credentials',
    `redirect_uri` VARCHAR(500) NULL DEFAULT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_oauth_clients_client_id` (`client_id`),
    KEY `idx_oauth_clients_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Tokens de acesso OAuth2 opacos (armazenados exclusivamente como hash SHA-256)
CREATE TABLE IF NOT EXISTS `oauth_access_tokens` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `token_hash` CHAR(64) NOT NULL,
    `oauth_client_id` BIGINT UNSIGNED NOT NULL,
    `scopes` VARCHAR(255) NOT NULL DEFAULT '',
    `expires_at` DATETIME NOT NULL,
    `revoked_at` DATETIME NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_oauth_access_tokens_hash` (`token_hash`),
    KEY `idx_oauth_access_tokens_client` (`oauth_client_id`),
    KEY `idx_oauth_access_tokens_expires` (`expires_at`),
    CONSTRAINT `fk_oauth_access_tokens_client`
        FOREIGN KEY (`oauth_client_id`) REFERENCES `oauth_clients` (`id`)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Tokens de renovação OAuth2 (reservado para evolução futura, ex.: authorization_code)
CREATE TABLE IF NOT EXISTS `oauth_refresh_tokens` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `token_hash` CHAR(64) NOT NULL,
    `access_token_id` BIGINT UNSIGNED NOT NULL,
    `oauth_client_id` BIGINT UNSIGNED NOT NULL,
    `scopes` VARCHAR(255) NOT NULL DEFAULT '',
    `expires_at` DATETIME NOT NULL,
    `revoked_at` DATETIME NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_oauth_refresh_tokens_hash` (`token_hash`),
    KEY `idx_oauth_refresh_tokens_access` (`access_token_id`),
    KEY `idx_oauth_refresh_tokens_client` (`oauth_client_id`),
    KEY `idx_oauth_refresh_tokens_expires` (`expires_at`),
    CONSTRAINT `fk_oauth_refresh_tokens_access`
        FOREIGN KEY (`access_token_id`) REFERENCES `oauth_access_tokens` (`id`)
        ON DELETE CASCADE,
    CONSTRAINT `fk_oauth_refresh_tokens_client`
        FOREIGN KEY (`oauth_client_id`) REFERENCES `oauth_clients` (`id`)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Conexões dos bancos de dados exclusivos das APIs dos usuários
CREATE TABLE IF NOT EXISTS `api_databases` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(120) NOT NULL,
    `host` VARCHAR(255) NOT NULL,
    `port` SMALLINT UNSIGNED NOT NULL DEFAULT 3306,
    `database_name` VARCHAR(64) NOT NULL,
    `username` VARCHAR(128) NOT NULL,
    `password_encrypted` TEXT NOT NULL,
    `charset` VARCHAR(32) NOT NULL DEFAULT 'utf8mb4',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_api_databases_name` (`name`),
    KEY `idx_api_databases_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Definição dos endpoints REST dinâmicos sob /api/...
CREATE TABLE IF NOT EXISTS `api_endpoints` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `path` VARCHAR(255) NOT NULL,
    `description` VARCHAR(500) NULL DEFAULT NULL,
    `api_database_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_api_endpoints_path` (`path`),
    KEY `idx_api_endpoints_active` (`is_active`),
    KEY `idx_api_endpoints_database` (`api_database_id`),
    CONSTRAINT `fk_api_endpoints_database`
        FOREIGN KEY (`api_database_id`) REFERENCES `api_databases` (`id`)
        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Verbos HTTP configurados por endpoint (com sobrescrita opcional de banco)
CREATE TABLE IF NOT EXISTS `api_endpoint_methods` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `endpoint_id` BIGINT UNSIGNED NOT NULL,
    `http_method` ENUM('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS') NOT NULL,
    `api_database_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `requires_oauth` TINYINT(1) NOT NULL DEFAULT 0,
    `required_scope` VARCHAR(120) NULL DEFAULT NULL,
    `default_headers_json` TEXT NULL DEFAULT NULL,
    `routine_type` ENUM('inline_code', 'uploaded_script') NOT NULL DEFAULT 'inline_code',
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_api_endpoint_methods_pair` (`endpoint_id`, `http_method`),
    KEY `idx_api_endpoint_methods_database` (`api_database_id`),
    KEY `idx_api_endpoint_methods_active` (`is_active`),
    CONSTRAINT `fk_api_endpoint_methods_endpoint`
        FOREIGN KEY (`endpoint_id`) REFERENCES `api_endpoints` (`id`)
        ON DELETE CASCADE,
    CONSTRAINT `fk_api_endpoint_methods_database`
        FOREIGN KEY (`api_database_id`) REFERENCES `api_databases` (`id`)
        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Rotinas PHP versionadas vinculadas ao par endpoint + verbo HTTP
CREATE TABLE IF NOT EXISTS `api_routines` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `endpoint_method_id` BIGINT UNSIGNED NOT NULL,
    `version` INT UNSIGNED NOT NULL DEFAULT 1,
    `source_code` MEDIUMTEXT NULL DEFAULT NULL,
    `script_path` VARCHAR(255) NULL DEFAULT NULL,
    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
    `created_by` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_api_routines_method_version` (`endpoint_method_id`, `version`),
    KEY `idx_api_routines_method_active` (`endpoint_method_id`, `is_active`),
    KEY `idx_api_routines_created_by` (`created_by`),
    CONSTRAINT `fk_api_routines_method`
        FOREIGN KEY (`endpoint_method_id`) REFERENCES `api_endpoint_methods` (`id`)
        ON DELETE CASCADE,
    CONSTRAINT `fk_api_routines_user`
        FOREIGN KEY (`created_by`) REFERENCES `users` (`id`)
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Logs de requisições às APIs construídas
CREATE TABLE IF NOT EXISTS `api_request_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `endpoint_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `path` VARCHAR(255) NOT NULL,
    `http_method` VARCHAR(10) NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `http_status` SMALLINT UNSIGNED NOT NULL,
    `duration_ms` INT UNSIGNED NOT NULL DEFAULT 0,
    `oauth_client_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_api_request_logs_created` (`created_at`),
    KEY `idx_api_request_logs_endpoint_created` (`endpoint_id`, `created_at`),
    KEY `idx_api_request_logs_status` (`http_status`),
    KEY `idx_api_request_logs_client` (`oauth_client_id`),
    CONSTRAINT `fk_api_request_logs_endpoint`
        FOREIGN KEY (`endpoint_id`) REFERENCES `api_endpoints` (`id`)
        ON DELETE SET NULL,
    CONSTRAINT `fk_api_request_logs_client`
        FOREIGN KEY (`oauth_client_id`) REFERENCES `oauth_clients` (`id`)
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Logs de auditoria do painel administrativo
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NULL DEFAULT NULL,
    `action` VARCHAR(100) NOT NULL,
    `entity_type` VARCHAR(80) NOT NULL,
    `entity_id` VARCHAR(80) NULL DEFAULT NULL,
    `details_json` TEXT NULL DEFAULT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_logs_created` (`created_at`),
    KEY `idx_audit_logs_user` (`user_id`),
    KEY `idx_audit_logs_entity` (`entity_type`, `entity_id`),
    CONSTRAINT `fk_audit_logs_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Controle de rate limiting e proteção contra força bruta
CREATE TABLE IF NOT EXISTS `rate_limits` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `bucket_key` VARCHAR(191) NOT NULL,
    `hits` INT UNSIGNED NOT NULL DEFAULT 0,
    `window_reset_at` DATETIME NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_rate_limits_bucket` (`bucket_key`),
    KEY `idx_rate_limits_window_reset` (`window_reset_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. Configurações globais em chave/valor
CREATE TABLE IF NOT EXISTS `app_settings` (
    `setting_key` VARCHAR(100) NOT NULL,
    `setting_value` TEXT NOT NULL,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Configurações padrão iniciais
INSERT IGNORE INTO `app_settings` (`setting_key`, `setting_value`) VALUES
    ('app_name', 'PHP RESTful API Builder'),
    ('timezone', 'America/Sao_Paulo'),
    ('rate_limit_requests_per_minute', '60'),
    ('login_max_attempts_per_15m', '10'),
    ('oauth_token_ttl_seconds', '3600'),
    ('cors_allowed_origins', '*'),
    ('cors_allowed_methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS'),
    ('cors_allowed_headers', 'Authorization, Content-Type, Accept'),
    ('max_upload_kb', '512'),
    ('max_payload_kb', '1024'),
    ('routine_timeout_seconds', '15'),
    ('log_retention_days', '30'),
    ('session_idle_timeout_seconds', '1800'),
    ('blocked_php_functions', 'exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,eval,dl');
