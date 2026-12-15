CREATE TABLE IF NOT EXISTS users (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, username VARCHAR(32) NOT NULL UNIQUE,
 display_name VARCHAR(80) NOT NULL, password_hash VARCHAR(255) NOT NULL,
 role ENUM('admin','user') NOT NULL DEFAULT 'user', enabled TINYINT NOT NULL DEFAULT 1,
 failed_count INT UNSIGNED NOT NULL DEFAULT 0, first_failure BIGINT NOT NULL DEFAULT 0,
 locked_until BIGINT NOT NULL DEFAULT 0, permanent_locked TINYINT NOT NULL DEFAULT 0, session_version INT UNSIGNED NOT NULL DEFAULT 1,
 email VARCHAR(190) NULL UNIQUE, email_verified_at BIGINT NULL, lock_reason VARCHAR(240) NOT NULL DEFAULT '', created_at BIGINT NOT NULL, last_login BIGINT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS events (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, user_id BIGINT UNSIGNED NULL,
 username VARCHAR(32) NOT NULL, event_type VARCHAR(24) NOT NULL, ip VARCHAR(45) NOT NULL,
 client VARCHAR(240) NOT NULL, detail VARCHAR(255) NOT NULL, created_at BIGINT NOT NULL,
 INDEX ix_events_user_time(user_id,created_at), INDEX ix_events_time(created_at), INDEX ix_events_type(event_type), INDEX ix_events_ip_time(ip,created_at,event_type),
 CONSTRAINT fk_events_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS known_clients (
 user_id BIGINT UNSIGNED NOT NULL, fingerprint CHAR(64) NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(user_id,fingerprint), CONSTRAINT fk_client_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS rate_limits (
 ip VARCHAR(45) PRIMARY KEY, blocked_until BIGINT NOT NULL DEFAULT 0, blocked_event_id BIGINT UNSIGNED NULL, window_start BIGINT NOT NULL, hits INT UNSIGNED NOT NULL, warned TINYINT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS event_reviews (
 event_id BIGINT UNSIGNED NOT NULL, audience ENUM('admin','user') NOT NULL,
 reviewed_by BIGINT UNSIGNED NOT NULL, reviewed_at BIGINT NOT NULL, status VARCHAR(24) NOT NULL DEFAULT 'resolved', note VARCHAR(240) NOT NULL DEFAULT '',
 PRIMARY KEY(event_id,audience), CONSTRAINT fk_review_event FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE,
 CONSTRAINT fk_review_user FOREIGN KEY(reviewed_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS security_settings (
 name VARCHAR(40) PRIMARY KEY, value INT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS account_mfa (
 user_id BIGINT UNSIGNED PRIMARY KEY, secret_box VARCHAR(255) NOT NULL,
 last_step BIGINT NOT NULL DEFAULT -1, recovery_hashes TEXT NOT NULL,
 enabled_at BIGINT NOT NULL,
 CONSTRAINT fk_mfa_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS sessions (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, user_id BIGINT UNSIGNED NOT NULL, token_hash CHAR(64) NOT NULL UNIQUE,
 session_version INT UNSIGNED NOT NULL, login_event_id BIGINT UNSIGNED NULL, ip VARCHAR(45) NOT NULL, client VARCHAR(240) NOT NULL,
 created_at BIGINT NOT NULL,last_seen BIGINT NOT NULL,expires_at BIGINT NOT NULL,revoked_at BIGINT NULL,
 INDEX ix_sessions_owner(user_id,revoked_at,last_seen), CONSTRAINT fk_sessions_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
 CONSTRAINT fk_sessions_event FOREIGN KEY(login_event_id) REFERENCES events(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS event_context (
 event_id BIGINT UNSIGNED PRIMARY KEY,rule_code VARCHAR(40) NOT NULL,window_start BIGINT NOT NULL,window_end BIGINT NOT NULL,
 decision VARCHAR(255) NOT NULL,expires_at BIGINT NULL,evidence_ids TEXT NOT NULL,
 CONSTRAINT fk_context_event FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS admin_audit_logs (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,actor_id BIGINT UNSIGNED NOT NULL,actor_name VARCHAR(32) NOT NULL,action VARCHAR(40) NOT NULL,
 target_id BIGINT UNSIGNED NULL,reason VARCHAR(255) NOT NULL,old_value TEXT NOT NULL,new_value TEXT NOT NULL,created_at BIGINT NOT NULL,
 INDEX ix_audit_time(created_at),INDEX ix_audit_target(target_id,created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS password_reset_tokens (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,user_id BIGINT UNSIGNED NOT NULL,purpose ENUM('verify','reset') NOT NULL,
 email VARCHAR(190) NOT NULL,token_hash CHAR(64) NOT NULL UNIQUE,created_at BIGINT NOT NULL,expires_at BIGINT NOT NULL,used_at BIGINT NULL,
 session_version INT UNSIGNED NOT NULL,INDEX ix_reset_user(user_id,purpose,created_at),CONSTRAINT fk_reset_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS action_limits (
 scope_key CHAR(64) PRIMARY KEY,window_start BIGINT NOT NULL,hits INT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_reads (
 event_id BIGINT UNSIGNED NOT NULL, audience ENUM('admin','user') NOT NULL,
 read_by BIGINT UNSIGNED NOT NULL, read_at BIGINT NOT NULL,
 PRIMARY KEY(event_id,audience), CONSTRAINT fk_read_event FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE,
 CONSTRAINT fk_read_user FOREIGN KEY(read_by) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS support_requests (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 ref CHAR(12) NOT NULL UNIQUE, user_id BIGINT UNSIGNED NULL,
 kind VARCHAR(12) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending',
 supplied_name VARCHAR(80) NOT NULL, email_hint VARCHAR(190) NOT NULL DEFAULT '',
 email_match TINYINT NOT NULL DEFAULT 0, profile_hash CHAR(64) NOT NULL,
 created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, decided_at BIGINT NULL,
 reset_hash CHAR(64) NULL UNIQUE, lock_marker BIGINT UNSIGNED NOT NULL DEFAULT 0,
 INDEX ix_support_queue(status,expires_at), INDEX ix_support_owner(user_id,status),
 CONSTRAINT fk_support_owner FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
