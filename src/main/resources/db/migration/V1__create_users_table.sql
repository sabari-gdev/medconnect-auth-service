-- ============================================================
-- MedConnect Auth Service — V1 Migration
-- Creates the core users and roles tables
-- ============================================================

-- Enable UUID generation
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ──────────────────────────────────────────
-- ENUM Types
-- ──────────────────────────────────────────
CREATE TYPE user_role AS ENUM (
    'PATIENT',
    'DOCTOR',
    'ADMIN',
    'RECEPTIONIST'
);

CREATE TYPE auth_provider AS ENUM (
    'LOCAL',
    'GOOGLE'
);

CREATE TYPE account_status AS ENUM (
    'ACTIVE',
    'INACTIVE',
    'SUSPENDED',
    'PENDING_VERIFICATION'
);

-- ──────────────────────────────────────────
-- USERS TABLE
-- ──────────────────────────────────────────
CREATE TABLE users (
    -- Identity
                       id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                       email               VARCHAR(255) NOT NULL UNIQUE,
                       password_hash       VARCHAR(255),                    -- NULL for OAuth users

    -- Profile basics
                       first_name          VARCHAR(100) NOT NULL,
                       last_name           VARCHAR(100) NOT NULL,
                       phone_number        VARCHAR(20),

    -- Role & Status
                       role                user_role NOT NULL DEFAULT 'PATIENT',
                       status              account_status NOT NULL DEFAULT 'PENDING_VERIFICATION',

    -- Auth Provider
                       provider            auth_provider NOT NULL DEFAULT 'LOCAL',
                       provider_id         VARCHAR(255),                    -- Google's unique user ID

    -- Email Verification
                       email_verified      BOOLEAN NOT NULL DEFAULT FALSE,
                       verification_token  VARCHAR(255),
                       verification_token_expiry TIMESTAMP WITH TIME ZONE,

    -- Password Reset
                       reset_token         VARCHAR(255),
                       reset_token_expiry  TIMESTAMP WITH TIME ZONE,

    -- Two Factor Auth
                       two_factor_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
                       two_factor_secret   VARCHAR(255),                    -- TOTP secret (encrypted)

    -- Security
                       failed_login_attempts   INTEGER NOT NULL DEFAULT 0,
                       locked_until            TIMESTAMP WITH TIME ZONE,
                       last_login_at           TIMESTAMP WITH TIME ZONE,
                       last_login_ip           VARCHAR(45),                 -- IPv4 or IPv6

    -- Soft Delete
                       deleted_at          TIMESTAMP WITH TIME ZONE,

    -- Auditing
                       created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
                       updated_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- ──────────────────────────────────────────
-- REFRESH TOKENS TABLE
-- ──────────────────────────────────────────
CREATE TABLE refresh_tokens (
                                id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                                user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                                token       VARCHAR(512) NOT NULL UNIQUE,
                                device_info VARCHAR(255),                            -- Browser/device name
                                ip_address  VARCHAR(45),
                                expires_at  TIMESTAMP WITH TIME ZONE NOT NULL,
                                revoked     BOOLEAN NOT NULL DEFAULT FALSE,
                                revoked_at  TIMESTAMP WITH TIME ZONE,
                                created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- ──────────────────────────────────────────
-- AUDIT LOGS TABLE
-- ──────────────────────────────────────────
CREATE TABLE audit_logs (
                            id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                            user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
                            action      VARCHAR(100) NOT NULL,                   -- e.g. LOGIN, LOGOUT, PASSWORD_RESET
                            description TEXT,
                            ip_address  VARCHAR(45),
                            user_agent  TEXT,
                            success     BOOLEAN NOT NULL DEFAULT TRUE,
                            created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- ──────────────────────────────────────────
-- INDEXES — for query performance
-- ──────────────────────────────────────────
CREATE INDEX idx_users_email         ON users(email);
CREATE INDEX idx_users_role          ON users(role);
CREATE INDEX idx_users_status        ON users(status);
CREATE INDEX idx_users_provider      ON users(provider);
CREATE INDEX idx_users_deleted_at    ON users(deleted_at);
CREATE INDEX idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_token ON refresh_tokens(token);
CREATE INDEX idx_audit_logs_user     ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_action   ON audit_logs(action);
CREATE INDEX idx_audit_logs_created  ON audit_logs(created_at);

-- ──────────────────────────────────────────
-- AUTO UPDATE updated_at TRIGGER
-- ──────────────────────────────────────────
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();