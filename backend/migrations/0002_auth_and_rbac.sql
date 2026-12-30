-- Phase 2: Authentication and RBAC Schema Enhancements

-- 1. Add authentication & lockout columns to users table
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;

-- 2. Seed standard SOC roles
INSERT INTO roles (name, description, permissions)
VALUES
    ('ADMIN', 'Full system administrator with unrestricted access', '["*"]'::jsonb),
    ('SOC_MANAGER', 'Security Operations Center manager with triage and operational oversight', '["soc:view_all", "incidents:manage", "alerts:manage", "analysts:assign", "analytics:view", "reports:generate"]'::jsonb),
    ('SECURITY_ANALYST', 'Tier-1/2 Security analyst investigating assigned alerts and incidents', '["alerts:view_assigned", "alerts:investigate", "incidents:view_assigned", "incidents:update", "activities:record", "metrics:view_personal"]'::jsonb),
    ('VIEWER', 'Read-only stakeholder with dashboard and reporting visibility', '["dashboard:view", "analytics:view", "reports:view"]'::jsonb)
ON CONFLICT (name) DO UPDATE SET
    description = EXCLUDED.description,
    permissions = EXCLUDED.permissions;

-- 3. Seed initial bootstrap admin placeholder
INSERT INTO users (username, email, password_hash, full_name, is_active)
VALUES (
    'admin',
    'admin@soc.internal',
    '$argon2id$v=19$m=19456,t=2,p=1$IKb4fzru40SPuUnqRdaNRg$amYkw1EpkLtavpUldPFvwXZZrsv2LT6DDAa9uZ5JB7c',
    'SOC Lead Administrator',
    true
)
ON CONFLICT (username) DO NOTHING;

-- Map admin user to ADMIN role
INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id FROM users u, roles r
WHERE u.username = 'admin' AND r.name = 'ADMIN'
ON CONFLICT (user_id, role_id) DO NOTHING;

-- 4. Authentication and Audit indexes
CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_is_active ON users (is_active);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs (action);