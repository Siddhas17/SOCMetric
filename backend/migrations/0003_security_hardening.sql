-- Phase 2.1: Authentication Security Hardening, Token Revocation, Password History & Immutable Audit

-- 1. Add session versioning and password change requirement to users table
ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INT NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false;

-- 2. Revoked Tokens Table (Supports instant logout and individual token revocation)
CREATE TABLE IF NOT EXISTS revoked_tokens (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    jti VARCHAR(64) NOT NULL UNIQUE,
    reason VARCHAR(128) NOT NULL DEFAULT 'LOGOUT',
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_jti ON revoked_tokens (jti);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at ON revoked_tokens (expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_user_id ON revoked_tokens (user_id);

-- 3. Password History Table (Prevents password reuse)
CREATE TABLE IF NOT EXISTS user_password_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_password_history_user_id ON user_password_history (user_id);

-- Archive existing admin password hash into history to prevent reuse
INSERT INTO user_password_history (user_id, password_hash)
SELECT id, password_hash FROM users WHERE username = 'admin'
ON CONFLICT DO NOTHING;

-- Enforce password change requirement on existing default admin
UPDATE users SET must_change_password = true WHERE username = 'admin';

-- 4. Append-Only Immutable Protection on audit_logs
CREATE OR REPLACE FUNCTION audit_logs_immutable_trigger()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit log entries are immutable and append-only. Modification or deletion is strictly prohibited by security policy.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_immutable_trigger();

-- 5. Strict Permission Enforcement for soc_app
-- Revoke destructive permissions on audit_logs
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM soc_app;
GRANT SELECT, INSERT ON audit_logs TO soc_app;

-- Grant required operational permissions for new tables to soc_app
GRANT SELECT, INSERT, DELETE ON revoked_tokens TO soc_app;
GRANT SELECT, INSERT ON user_password_history TO soc_app;
