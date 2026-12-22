-- ============================================================================
-- Aegis · par Artémis Security (v3.0 — Suite B2B · NIS2 · Zero-Knowledge)
-- Schéma relationnel MySQL / MariaDB (12 tables InnoDB utf8mb4)
-- Compatible WAMP (MySQL 8.0+ / 9.x & MariaDB 10.6+ / 11.x) et Docker.
--
-- Principe défensif :
--   Aucun mot de passe maître, clé privée ou secret en clair n'est jamais
--   stocké en base. Seules des enveloppes AES-256-GCM et clés RSA-OAEP
--   enveloppées côté client transitent.
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `aegis_locker`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `aegis_locker`;

-- ----------------------------------------------------------------------------
-- 1. Utilisateurs (identités, KDF local & paire de clés asymétriques d'équipe)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id`                  CHAR(36)        NOT NULL,
    `email`               VARCHAR(255)    NOT NULL,
    `display_name`        VARCHAR(120)    NOT NULL,
    `auth_verifier`       VARCHAR(255)    NOT NULL COMMENT 'Argon2id/Bcrypt de deriveAuthKey()',
    `kdf_algorithm`       VARCHAR(32)     NOT NULL DEFAULT 'PBKDF2-SHA256',
    `kdf_iterations`      INT UNSIGNED    NOT NULL DEFAULT 310000,
    `kdf_salt_b64`        VARCHAR(64)     NOT NULL,
    `public_key_spki_b64` TEXT            NULL DEFAULT NULL COMMENT 'Clé publique RSA-OAEP-2048 SPKI pour le partage d''équipe Zero-Knowledge',
    `enc_private_key_json` MEDIUMTEXT     NULL DEFAULT NULL COMMENT 'Clé privée RSA-OAEP chiffrée en AES-256-GCM par la clé maître locale',
    `role`                ENUM('user', 'auditor', 'admin') NOT NULL DEFAULT 'user',
    `is_active`           TINYINT(1)      NOT NULL DEFAULT 1,
    `last_login_at`       DATETIME        NULL DEFAULT NULL,
    `created_at`          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_users_email` (`email`),
    KEY `idx_users_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. Coffres-forts personnels chiffrés
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `vaults` (
    `id`                CHAR(36)          NOT NULL,
    `user_id`           CHAR(36)          NOT NULL,
    `name`              VARCHAR(120)      NOT NULL DEFAULT 'Coffre principal',
    `format_version`    SMALLINT UNSIGNED NOT NULL DEFAULT 1,
    `cipher_algorithm`  VARCHAR(32)       NOT NULL DEFAULT 'AES-256-GCM',
    `iv_b64`            VARCHAR(32)       NOT NULL,
    `kdf_params_json`   TEXT              NOT NULL,
    `encrypted_blob`    MEDIUMTEXT        NOT NULL,
    `envelope_sha256`   CHAR(64)          NOT NULL,
    `revision`          INT UNSIGNED      NOT NULL DEFAULT 1,
    `created_at`        DATETIME          NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`        DATETIME          NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_vaults_user_primary` (`user_id`),
    CONSTRAINT `fk_vaults_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. Entrées individuelles (synchronisation granulaire facultative)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `vault_items` (
    `id`                CHAR(36)        NOT NULL,
    `vault_id`          CHAR(36)        NOT NULL,
    `category_hint`     VARCHAR(32)     NULL DEFAULT NULL,
    `iv_b64`            VARCHAR(32)     NOT NULL,
    `ciphertext_b64`    TEXT            NOT NULL,
    `aad_version`       VARCHAR(32)     NOT NULL DEFAULT 'aegis-item-v1',
    `revision`          INT UNSIGNED    NOT NULL DEFAULT 1,
    `deleted_at`        DATETIME        NULL DEFAULT NULL,
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_vault_items_vault_id` (`vault_id`),
    KEY `idx_vault_items_deleted` (`deleted_at`),
    CONSTRAINT `fk_vault_items_vault`
        FOREIGN KEY (`vault_id`) REFERENCES `vaults` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. Sessions API (jetons opaques hachés SHA-256)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `sessions` (
    `id`                CHAR(36)        NOT NULL,
    `user_id`           CHAR(36)        NOT NULL,
    `token_sha256`      CHAR(64)        NOT NULL,
    `ip_address`        VARCHAR(45)     NULL DEFAULT NULL,
    `user_agent_hash`   CHAR(64)        NULL DEFAULT NULL,
    `expires_at`        DATETIME        NOT NULL,
    `revoked_at`        DATETIME        NULL DEFAULT NULL,
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_sessions_token_sha256` (`token_sha256`),
    KEY `idx_sessions_user_expires` (`user_id`, `expires_at`),
    CONSTRAINT `fk_sessions_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. Authentification multifacteur (2FA TOTP RFC 6238 + codes de secours)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `user_mfa` (
    `user_id`               CHAR(36)        NOT NULL,
    `totp_secret_b32`       VARCHAR(128)    NOT NULL COMMENT 'Secret Base32 TOTP RFC 6238',
    `is_enabled`            TINYINT(1)      NOT NULL DEFAULT 0,
    `last_used_step`        BIGINT UNSIGNED NULL DEFAULT NULL COMMENT 'Anti-rejeu du dernier pas TOTP 30s',
    `recovery_hashes_json`  TEXT            NULL DEFAULT NULL COMMENT 'Tableau JSON de codes de secours hachés SHA-256',
    `enabled_at`            DATETIME        NULL DEFAULT NULL,
    `updated_at`            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`user_id`),
    CONSTRAINT `fk_user_mfa_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `mfa_challenges` (
    `ticket_sha256`     CHAR(64)        NOT NULL,
    `user_id`           CHAR(36)        NOT NULL,
    `expires_at`        DATETIME        NOT NULL,
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`ticket_sha256`),
    KEY `idx_mfa_challenges_expires` (`expires_at`),
    CONSTRAINT `fk_mfa_challenges_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. Équipes & Coffres partagés Zero-Knowledge (RBAC + clés RSA-OAEP enveloppées)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `teams` (
    `id`                CHAR(36)        NOT NULL,
    `name`              VARCHAR(120)    NOT NULL,
    `owner_user_id`     CHAR(36)        NOT NULL,
    `iv_b64`            VARCHAR(32)     NULL DEFAULT NULL,
    `encrypted_blob`    MEDIUMTEXT      NULL DEFAULT NULL COMMENT 'Coffret d''équipe chiffré AES-256-GCM par la clé d''équipe',
    `envelope_sha256`   CHAR(64)        NULL DEFAULT NULL,
    `revision`          INT UNSIGNED    NOT NULL DEFAULT 1,
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_teams_owner` (`owner_user_id`),
    CONSTRAINT `fk_teams_owner`
        FOREIGN KEY (`owner_user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `team_members` (
    `team_id`             CHAR(36)        NOT NULL,
    `user_id`             CHAR(36)        NOT NULL,
    `role`                ENUM('owner', 'admin', 'editor', 'viewer') NOT NULL DEFAULT 'editor',
    `wrapped_team_key_b64` TEXT           NOT NULL COMMENT 'Clé AES-256 d''équipe chiffrée par la clé publique RSA-OAEP du membre',
    `added_at`            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`team_id`, `user_id`),
    KEY `idx_team_members_user` (`user_id`),
    CONSTRAINT `fk_tm_team`
        FOREIGN KEY (`team_id`) REFERENCES `teams` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT `fk_tm_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. Partage éphémère Zero-Knowledge (Aegis Drop — Burn After Reading)
--    La clé AES-256 reste dans le #fragment d'URL et n'est JAMAIS envoyée ici.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ephemeral_shares` (
    `id`                VARCHAR(32)       NOT NULL,
    `iv_b64`            VARCHAR(32)       NOT NULL,
    `ciphertext_b64`    MEDIUMTEXT        NOT NULL,
    `hint_title`        VARCHAR(120)      NULL DEFAULT NULL,
    `remaining_views`   SMALLINT UNSIGNED NOT NULL DEFAULT 1,
    `max_views`         SMALLINT UNSIGNED NOT NULL DEFAULT 1,
    `expires_at`        DATETIME          NOT NULL,
    `created_ip`        VARCHAR(45)       NULL DEFAULT NULL,
    `created_at`        DATETIME          NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_shares_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 8. Journal d'audit défensif (NIS2 Article 21)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id`                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id`           CHAR(36)        NULL DEFAULT NULL,
    `vault_id`          CHAR(36)        NULL DEFAULT NULL,
    `event_type`        VARCHAR(64)     NOT NULL,
    `severity`          ENUM('info', 'warning', 'critical') NOT NULL DEFAULT 'info',
    `ip_address`        VARCHAR(45)     NULL DEFAULT NULL,
    `metadata_json`     TEXT            NULL DEFAULT NULL,
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    KEY `idx_audit_user_created` (`user_id`, `created_at`),
    KEY `idx_audit_event_type` (`event_type`),
    CONSTRAINT `fk_audit_user`
        FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT `fk_audit_vault`
        FOREIGN KEY (`vault_id`) REFERENCES `vaults` (`id`)
        ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 9. Demandes de devis & contact commercial
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `quote_requests` (
    `id`                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `reference_code`    VARCHAR(32)     NOT NULL,
    `plan`              VARCHAR(120)    NOT NULL,
    `full_name`         VARCHAR(150)    NOT NULL,
    `email`             VARCHAR(255)    NOT NULL,
    `team_scope`        VARCHAR(255)    NULL DEFAULT NULL,
    `notes`             TEXT            NULL DEFAULT NULL,
    `ip_address`        VARCHAR(45)     NULL DEFAULT NULL,
    `status`            ENUM('new', 'contacted', 'archived') NOT NULL DEFAULT 'new',
    `created_at`        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_quote_reference` (`reference_code`),
    KEY `idx_quote_created` (`created_at`),
    KEY `idx_quote_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 10. Limitation de débit API (Rate Limiting SQL atomique)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `rate_limits` (
    `bucket_key`        CHAR(64)        NOT NULL,
    `attempts`          INT UNSIGNED    NOT NULL DEFAULT 1,
    `window_reset_at`   DATETIME        NOT NULL,
    PRIMARY KEY (`bucket_key`),
    KEY `idx_rate_limits_reset` (`window_reset_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
