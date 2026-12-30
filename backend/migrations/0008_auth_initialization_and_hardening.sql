-- Phase 2.2: Authentication Initialization Hardening, Irreversible Setup State,
-- Atomic SECURITY DEFINER Onboarding, Pre-Initialization Table Protections, & Least-Privilege Grants

-- 1. Singleton System Initialization Table
CREATE TABLE IF NOT EXISTS system_initialization (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id = TRUE),
    is_initialized BOOLEAN NOT NULL DEFAULT FALSE,
    initialization_provenance VARCHAR(32) NOT NULL DEFAULT 'UNINITIALIZED'
        CHECK (initialization_provenance IN ('UNINITIALIZED', 'LIVE_SETUP', 'AUDIT_EVENT', 'LEGACY_INFERRED')),
    initialized_at TIMESTAMPTZ,
    initialized_by_user_id UUID REFERENCES users(id) ON DELETE RESTRICT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_system_initialization_provenance CHECK (
        (
            is_initialized = FALSE
            AND initialization_provenance = 'UNINITIALIZED'
            AND initialized_at IS NULL
            AND initialized_by_user_id IS NULL
        )
        OR (
            is_initialized = TRUE
            AND initialization_provenance IN ('LIVE_SETUP', 'AUDIT_EVENT')
            AND initialized_at IS NOT NULL
            AND initialized_by_user_id IS NOT NULL
        )
        OR (
            is_initialized = TRUE
            AND initialization_provenance = 'LEGACY_INFERRED'
            AND initialized_at IS NULL
            AND initialized_by_user_id IS NOT NULL
        )
    )
);

-- 2. Verify Consistent Table Ownership & Perform Provenance-Safe Backfill (Fail Closed on Ambiguity)
DO $$
DECLARE
    v_schema TEXT := pg_catalog.current_schema();
    v_current_role_oid OID;
    v_bootstrap_hash_sha256 CONSTANT TEXT := '1c043daef6b7df7fa41a3771de8f78957157d1908ea1ad2759a519fced59d5f5';
    v_tbl TEXT;
    v_tbl_owner OID;
    v_total_setup_events INT;
    v_valid_setup_events INT;
    v_audit_user_id UUID;
    v_audit_timestamp TIMESTAMPTZ;
    v_bootstrap_count INT;
    v_bootstrap_admin RECORD;
    v_other_admin_count INT;
    v_unaudited_other_admins INT;
    v_history_count INT;
    v_pw_change_count INT;
    v_boot_hist RECORD;
    v_curr_hist RECORD;
    v_valid_pw_change_count INT;
BEGIN
    SELECT r.oid INTO v_current_role_oid
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = current_user;

    -- Confirm migrating role owns all security-sensitive tables in this schema
    FOREACH v_tbl IN ARRAY ARRAY[
        'users', 'roles', 'user_roles', 'user_password_history',
        'audit_logs', 'revoked_tokens', 'system_initialization'
    ]
    LOOP
        SELECT c.relowner INTO v_tbl_owner
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = v_schema AND c.relname = v_tbl;

        IF v_tbl_owner IS DISTINCT FROM v_current_role_oid THEN
            RAISE EXCEPTION 'FAIL CLOSED [0008]: Table %.% must be owned by migrating role %.',
                v_schema, v_tbl, current_user;
        END IF;
    END LOOP;

    -- Idempotency check if singleton state row already exists
    IF EXISTS (SELECT 1 FROM system_initialization WHERE id = TRUE) THEN
        RETURN;
    END IF;

    -- A. Inspect ADMIN_INITIAL_SETUP_COMPLETED audit events with full structural, metadata, and actor checks
    SELECT COUNT(*) INTO v_total_setup_events
    FROM audit_logs
    WHERE action = 'ADMIN_INITIAL_SETUP_COMPLETED';

    SELECT COUNT(*),
           MIN(a.timestamp),
           (ARRAY_AGG(a.user_id ORDER BY a.timestamp ASC))[1]
    INTO v_valid_setup_events, v_audit_timestamp, v_audit_user_id
    FROM audit_logs a
    JOIN users u ON u.id = a.user_id
    JOIN user_roles ur ON ur.user_id = u.id
    JOIN roles r ON r.id = ur.role_id
    WHERE a.action = 'ADMIN_INITIAL_SETUP_COMPLETED'
      AND a.entity_type = 'USER'
      AND a.user_id IS NOT NULL
      AND a.entity_id IS NOT NULL
      AND a.entity_id = a.user_id::text
      AND a.timestamp IS NOT NULL
      AND r.name = 'ADMIN'
      AND pg_catalog.jsonb_typeof(a.details) = 'object'
      AND pg_catalog.jsonb_typeof(a.details -> 'username') = 'string'
      AND pg_catalog.length(pg_catalog.btrim(a.details ->> 'username')) >= 3
      AND pg_catalog.jsonb_typeof(a.details -> 'email') = 'string'
      AND pg_catalog.position('@' IN (a.details ->> 'email')) > 1
      AND pg_catalog.jsonb_typeof(a.details -> 'roles') = 'array'
      AND pg_catalog.jsonb_array_length(a.details -> 'roles') >= 1
      AND NOT EXISTS (
          SELECT 1
          FROM pg_catalog.jsonb_array_elements(a.details -> 'roles') AS el
          WHERE pg_catalog.jsonb_typeof(el) <> 'string'
      )
      AND (a.details -> 'roles') ? 'ADMIN'
      AND LOWER(a.details ->> 'username') = LOWER(u.username)
      AND LOWER(a.details ->> 'email') = LOWER(u.email)
      AND u.password_hash LIKE '$argon2id$%'
      AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(u.password_hash, 'UTF8')), 'hex') <> v_bootstrap_hash_sha256
      AND EXISTS (
          SELECT 1 FROM user_password_history h
          WHERE h.user_id = u.id
            AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(h.password_hash, 'UTF8')), 'hex') <> v_bootstrap_hash_sha256
      )
      AND EXISTS (
          SELECT 1 FROM user_password_history h
          WHERE h.user_id = u.id
            AND h.password_hash = u.password_hash
      );

    -- Reject duplicate, orphaned, incomplete, or contradictory setup audit events
    IF v_total_setup_events > 1 OR (v_total_setup_events = 1 AND v_valid_setup_events <> 1) THEN
        RAISE EXCEPTION 'FAIL CLOSED [0008]: Invalid ADMIN_INITIAL_SETUP_COMPLETED audit state (total=%, valid=%). Controlled soc_migrator recovery required.',
            v_total_setup_events, v_valid_setup_events;
    END IF;

    IF v_valid_setup_events = 1 THEN
        IF EXISTS (
            SELECT 1 FROM users u
            WHERE LOWER(u.username) = 'admin'
              AND u.id <> v_audit_user_id
              AND u.must_change_password = TRUE
        ) THEN
            RAISE EXCEPTION 'FAIL CLOSED [0008]: Uninitialized bootstrap admin coexists with setup audit event for user %. Controlled soc_migrator recovery required.',
                v_audit_user_id;
        END IF;

        INSERT INTO system_initialization (
            id, is_initialized, initialization_provenance, initialized_at, initialized_by_user_id
        ) VALUES (
            TRUE, TRUE, 'AUDIT_EVENT', v_audit_timestamp, v_audit_user_id
        );
        RETURN;
    END IF;

    -- B. No setup audit event: inspect strictly the known bootstrap administrator record
    SELECT COUNT(*) INTO v_bootstrap_count
    FROM users u
    WHERE LOWER(u.username) = 'admin' OR LOWER(u.email) = 'admin@soc.internal';

    IF v_bootstrap_count <> 1 THEN
        RAISE EXCEPTION 'FAIL CLOSED [0008]: Expected exactly 1 bootstrap admin candidate without setup audit event (found %). Controlled soc_migrator recovery required.',
            v_bootstrap_count;
    END IF;

    SELECT u.id, u.username, u.email, u.password_hash, u.is_active, u.must_change_password
    INTO v_bootstrap_admin
    FROM users u
    JOIN user_roles ur ON ur.user_id = u.id
    JOIN roles r ON r.id = ur.role_id
    WHERE LOWER(u.username) = 'admin'
      AND LOWER(u.email) = 'admin@soc.internal'
      AND r.name = 'ADMIN';

    IF v_bootstrap_admin.id IS NULL THEN
        RAISE EXCEPTION 'FAIL CLOSED [0008]: Known bootstrap admin (admin / admin@soc.internal with ADMIN role) not found. Controlled soc_migrator recovery required.';
    END IF;

    -- Explicitly disabled bootstrap admin pre-setup requires controlled recovery review
    IF v_bootstrap_admin.is_active IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'FAIL CLOSED [0008]: Known bootstrap admin % is inactive without setup audit history. Controlled soc_migrator recovery required.',
            v_bootstrap_admin.id;
    END IF;

    SELECT COUNT(*) INTO v_other_admin_count
    FROM users u
    JOIN user_roles ur ON ur.user_id = u.id
    JOIN roles r ON r.id = ur.role_id
    WHERE r.name = 'ADMIN'
      AND u.id <> v_bootstrap_admin.id;

    -- State S2: Clean Uninitialized Bootstrap Placeholder
    IF v_bootstrap_admin.must_change_password = TRUE
       AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_bootstrap_admin.password_hash, 'UTF8')), 'hex') = v_bootstrap_hash_sha256 THEN

        SELECT COUNT(*) INTO v_history_count
        FROM user_password_history h
        WHERE h.user_id = v_bootstrap_admin.id;

        SELECT COUNT(*) INTO v_pw_change_count
        FROM audit_logs a
        WHERE a.user_id = v_bootstrap_admin.id AND a.action = 'PASSWORD_CHANGED';

        IF v_other_admin_count > 0 OR v_pw_change_count > 0 OR v_history_count > 1 THEN
            RAISE EXCEPTION 'FAIL CLOSED [0008]: Bootstrap admin appears uninitialized, but extra ADMINs (%), password-change audits (%), or history rows (%) exist. Controlled soc_migrator recovery required.',
                v_other_admin_count, v_pw_change_count, v_history_count;
        END IF;

        INSERT INTO system_initialization (
            id, is_initialized, initialization_provenance, initialized_at, initialized_by_user_id
        ) VALUES (
            TRUE, FALSE, 'UNINITIALIZED', NULL, NULL
        );
        RETURN;
    END IF;

    -- State S3: Legacy Bootstrap Rotation Inference (Zero Timestamp Fabrication)
    IF v_bootstrap_admin.must_change_password = FALSE
       AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_bootstrap_admin.password_hash, 'UTF8')), 'hex') <> v_bootstrap_hash_sha256 THEN

        -- Find archived 0002 bootstrap hash in history
        SELECT h.id, h.created_at INTO v_boot_hist
        FROM user_password_history h
        WHERE h.user_id = v_bootstrap_admin.id
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(h.password_hash, 'UTF8')), 'hex') = v_bootstrap_hash_sha256
        ORDER BY h.created_at ASC, h.id ASC
        LIMIT 1;

        -- Find latest history entry and prove it matches active password_hash and is distinct from bootstrap row
        SELECT h.id, h.password_hash, h.created_at INTO v_curr_hist
        FROM user_password_history h
        WHERE h.user_id = v_bootstrap_admin.id
        ORDER BY h.created_at DESC, h.id DESC
        LIMIT 1;

        IF v_boot_hist.id IS NOT NULL
           AND v_curr_hist.id IS NOT NULL
           AND v_curr_hist.id <> v_boot_hist.id
           AND v_curr_hist.password_hash = v_bootstrap_admin.password_hash
           AND v_curr_hist.created_at >= v_boot_hist.created_at THEN

            SELECT COUNT(*) INTO v_valid_pw_change_count
            FROM audit_logs a
            WHERE a.action = 'PASSWORD_CHANGED'
              AND a.entity_type = 'USER'
              AND a.user_id = v_bootstrap_admin.id
              AND a.entity_id = v_bootstrap_admin.id::text
              AND a.timestamp >= v_boot_hist.created_at
              AND pg_catalog.jsonb_typeof(a.details) = 'object'
              AND pg_catalog.jsonb_typeof(a.details -> 'username') = 'string'
              AND LOWER(a.details ->> 'username') = 'admin';

            -- Ensure any other ADMIN accounts were legitimately created via audited registration
            SELECT COUNT(*) INTO v_unaudited_other_admins
            FROM users u
            JOIN user_roles ur ON ur.user_id = u.id
            JOIN roles r ON r.id = ur.role_id
            WHERE r.name = 'ADMIN'
              AND u.id <> v_bootstrap_admin.id
              AND NOT EXISTS (
                  SELECT 1 FROM audit_logs ac
                  WHERE ac.action = 'USER_CREATED'
                    AND ac.entity_type = 'USER'
                    AND ac.entity_id = u.id::text
              );

            IF v_valid_pw_change_count >= 1 AND v_unaudited_other_admins = 0 THEN
                INSERT INTO system_initialization (
                    id, is_initialized, initialization_provenance, initialized_at, initialized_by_user_id
                ) VALUES (
                    TRUE, TRUE, 'LEGACY_INFERRED', NULL, v_bootstrap_admin.id
                );
                RETURN;
            END IF;
        END IF;
    END IF;

    -- All other ambiguous or contradictory states -> Fail Closed
    RAISE EXCEPTION 'FAIL CLOSED [0008]: Unable to prove initialization or clean uninitialized state for bootstrap admin %. Controlled soc_migrator recovery required.',
        v_bootstrap_admin.id;
END $$;

-- 3. Irreversible System Initialization Trigger (Strict Role-OID Equality)
CREATE OR REPLACE FUNCTION system_initialization_immutable_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_owner_oid OID;
    v_current_role_oid OID;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system_initialization record cannot be deleted.';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF EXISTS (SELECT 1 FROM system_initialization) THEN
            RAISE EXCEPTION 'system_initialization allows only one singleton state row.';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF OLD.is_initialized = TRUE THEN
            RAISE EXCEPTION 'Platform initialization is irreversible; state, provenance, initialized_at, and initialized_by_user_id are permanently frozen.';
        END IF;

        SELECT c.relowner INTO v_owner_oid FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
        SELECT r.oid INTO v_current_role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;

        IF v_current_role_oid IS NULL OR v_owner_oid IS NULL OR v_current_role_oid IS DISTINCT FROM v_owner_oid THEN
            RAISE EXCEPTION 'Direct runtime modification of system_initialization is prohibited for role "%".', current_user;
        END IF;

        IF OLD.is_initialized IS DISTINCT FROM FALSE
           OR OLD.initialization_provenance IS DISTINCT FROM 'UNINITIALIZED'
           OR NEW.id IS DISTINCT FROM TRUE
           OR NEW.is_initialized IS DISTINCT FROM TRUE
           OR NEW.initialization_provenance IS DISTINCT FROM 'LIVE_SETUP'
           OR NEW.initialized_at IS NULL
           OR NEW.initialized_by_user_id IS NULL THEN
            RAISE EXCEPTION 'Invalid system_initialization transition: only UNINITIALIZED -> LIVE_SETUP with initialized_at and initialized_by_user_id is permitted.';
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM users u
            JOIN user_roles ur ON ur.user_id = u.id
            JOIN roles r ON r.id = ur.role_id
            WHERE u.id = NEW.initialized_by_user_id
              AND r.name = 'ADMIN'
              AND u.is_active = TRUE
              AND u.must_change_password = FALSE
        ) THEN
            RAISE EXCEPTION 'initialized_by_user_id must reference an active ADMIN with must_change_password = FALSE.';
        END IF;

        RETURN NEW;
    END IF;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_system_initialization_immutable ON system_initialization;
CREATE TRIGGER trg_system_initialization_immutable
BEFORE INSERT OR UPDATE OR DELETE ON system_initialization
FOR EACH ROW
EXECUTE FUNCTION system_initialization_immutable_trigger();

-- 4. Protected Audit Actions Trigger (Permanent: Pre- & Post-Initialization)
CREATE OR REPLACE FUNCTION audit_logs_protected_action_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_owner_oid OID;
    v_current_role_oid OID;
BEGIN
    IF NEW.action IN (
        'ADMIN_INITIAL_SETUP_COMPLETED',
        'PRIVILEGED_INITIALIZATION_RECOVERY',
        'PRIVILEGED_RECOVERY_QUARANTINE'
    ) THEN
        SELECT c.relowner INTO v_owner_oid FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
        SELECT r.oid INTO v_current_role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;

        IF v_current_role_oid IS NULL OR v_owner_oid IS NULL OR v_current_role_oid IS DISTINCT FROM v_owner_oid THEN
            RAISE EXCEPTION 'Insertion of protected audit action "%" is prohibited for role "%".',
                NEW.action, current_user;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_protected_action ON audit_logs;
CREATE TRIGGER trg_audit_logs_protected_action
BEFORE INSERT ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_protected_action_trigger();

-- 5. Pre-Initialization Protections on users, user_roles, and user_password_history
CREATE OR REPLACE FUNCTION pre_init_protect_users_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_owner_oid OID;
    v_current_role_oid OID;
    v_initialized BOOLEAN;
BEGIN
    SELECT c.relowner INTO v_owner_oid FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    SELECT r.oid INTO v_current_role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;

    IF v_current_role_oid IS NOT NULL AND v_owner_oid IS NOT NULL AND v_current_role_oid = v_owner_oid THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        ELSE
            RETURN NEW;
        END IF;
    END IF;

    SELECT s.is_initialized INTO v_initialized FROM system_initialization s WHERE s.id = TRUE;
    IF v_initialized IS DISTINCT FROM TRUE THEN
        IF TG_OP = 'INSERT' OR TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'Non-owner % on users is prohibited prior to initial administrator setup.', TG_OP;
        ELSIF TG_OP = 'UPDATE' THEN
            -- Explicit allowlist only: failed_login_attempts, locked_until, updated_at.
            -- All other existing and future user columns are immutable by default pre-initialization.
            IF (pg_catalog.to_jsonb(NEW) - ARRAY['failed_login_attempts', 'locked_until', 'updated_at'])
               IS DISTINCT FROM
               (pg_catalog.to_jsonb(OLD) - ARRAY['failed_login_attempts', 'locked_until', 'updated_at']) THEN
                RAISE EXCEPTION 'Pre-initialization UPDATE on users is restricted strictly to lockout tracking columns.';
            END IF;
            IF NEW.failed_login_attempts < OLD.failed_login_attempts THEN
                RAISE EXCEPTION 'Pre-initialization failed_login_attempts cannot be decremented by non-owner roles.';
            END IF;
        END IF;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSE
        RETURN NEW;
    END IF;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION pre_init_protect_assoc_and_history_trigger()
RETURNS TRIGGER AS $$
DECLARE
    v_owner_oid OID;
    v_current_role_oid OID;
    v_initialized BOOLEAN;
BEGIN
    SELECT c.relowner INTO v_owner_oid FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    SELECT r.oid INTO v_current_role_oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;

    IF v_current_role_oid IS NOT NULL AND v_owner_oid IS NOT NULL AND v_current_role_oid = v_owner_oid THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        ELSE
            RETURN NEW;
        END IF;
    END IF;

    SELECT s.is_initialized INTO v_initialized FROM system_initialization s WHERE s.id = TRUE;
    IF v_initialized IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Non-owner % on % is prohibited prior to initial administrator setup.', TG_OP, TG_TABLE_NAME;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSE
        RETURN NEW;
    END IF;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_pre_init_protect_users ON users;
CREATE TRIGGER trg_pre_init_protect_users
BEFORE INSERT OR UPDATE OR DELETE ON users
FOR EACH ROW
EXECUTE FUNCTION pre_init_protect_users_trigger();

DROP TRIGGER IF EXISTS trg_pre_init_protect_user_roles ON user_roles;
CREATE TRIGGER trg_pre_init_protect_user_roles
BEFORE INSERT OR UPDATE OR DELETE ON user_roles
FOR EACH ROW
EXECUTE FUNCTION pre_init_protect_assoc_and_history_trigger();

DROP TRIGGER IF EXISTS trg_pre_init_protect_password_history ON user_password_history;
CREATE TRIGGER trg_pre_init_protect_password_history
BEFORE INSERT OR UPDATE OR DELETE ON user_password_history
FOR EACH ROW
EXECUTE FUNCTION pre_init_protect_assoc_and_history_trigger();

-- 6. Single Atomic SECURITY DEFINER Initial Administrator Setup Entry Point
CREATE OR REPLACE FUNCTION execute_initial_admin_setup(
    p_username VARCHAR(64),
    p_email VARCHAR(255),
    p_full_name VARCHAR(128),
    p_password_hash VARCHAR(255)
)
RETURNS TABLE (
    id UUID,
    username VARCHAR(64),
    email VARCHAR(255),
    full_name VARCHAR(128),
    is_active BOOLEAN,
    failed_login_attempts INT,
    locked_until TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    token_version INT,
    must_change_password BOOLEAN,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ
)
SECURITY DEFINER
AS $$
DECLARE
    v_bootstrap_hash_sha256 CONSTANT TEXT := '1c043daef6b7df7fa41a3771de8f78957157d1908ea1ad2759a519fced59d5f5';
    v_username TEXT := pg_catalog.btrim(p_username);
    v_email TEXT := pg_catalog.btrim(p_email);
    v_full_name TEXT := pg_catalog.btrim(p_full_name);
    v_now TIMESTAMPTZ := CURRENT_TIMESTAMP;
    v_init RECORD;
    v_admin_role_id UUID;
    v_bootstrap RECORD;
    v_updated RECORD;
BEGIN
    IF v_username IS NULL OR pg_catalog.length(v_username) < 3 OR pg_catalog.length(v_username) > 32 THEN
        RAISE EXCEPTION 'VALIDATION_ERROR: Username must be between 3 and 32 characters.' USING ERRCODE = 'SOC03';
    END IF;
    IF v_email IS NULL OR pg_catalog.position('@' IN v_email) < 2 OR pg_catalog.length(v_email) > 255 THEN
        RAISE EXCEPTION 'VALIDATION_ERROR: Invalid email address format.' USING ERRCODE = 'SOC03';
    END IF;
    IF v_full_name IS NULL OR pg_catalog.length(v_full_name) < 2 OR pg_catalog.length(v_full_name) > 64 THEN
        RAISE EXCEPTION 'VALIDATION_ERROR: Full name must be between 2 and 64 characters.' USING ERRCODE = 'SOC03';
    END IF;
    IF p_password_hash IS NULL OR p_password_hash NOT LIKE '$argon2id$v=19$%' OR pg_catalog.length(p_password_hash) < 60 THEN
        RAISE EXCEPTION 'VALIDATION_ERROR: Invalid Argon2id password hash format.' USING ERRCODE = 'SOC03';
    END IF;
    IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_password_hash, 'UTF8')), 'hex') = v_bootstrap_hash_sha256 THEN
        RAISE EXCEPTION 'PASSWORD_REUSE: Cannot initialize with the bootstrap placeholder hash.' USING ERRCODE = 'SOC03';
    END IF;

    -- Serialize concurrent setup calls
    PERFORM pg_catalog.pg_advisory_xact_lock(88887777);

    SELECT s.is_initialized, s.initialization_provenance
    INTO v_init
    FROM system_initialization s
    WHERE s.id = TRUE
    FOR UPDATE;

    IF v_init IS NULL OR v_init.is_initialized IS DISTINCT FROM FALSE OR v_init.initialization_provenance IS DISTINCT FROM 'UNINITIALIZED' THEN
        RAISE EXCEPTION 'INITIALIZATION_ALREADY_COMPLETED: Initial administrator setup has already been completed.' USING ERRCODE = 'SOC01';
    END IF;

    SELECT r.id INTO v_admin_role_id FROM roles r WHERE r.name = 'ADMIN';
    IF v_admin_role_id IS NULL THEN
        RAISE EXCEPTION 'SETUP_INVARIANT_ERROR: Required ADMIN role is missing.' USING ERRCODE = 'SOC04';
    END IF;

    SELECT u.*
    INTO v_bootstrap
    FROM users u
    JOIN user_roles ur ON ur.user_id = u.id
    WHERE LOWER(u.username) = 'admin'
      AND LOWER(u.email) = 'admin@soc.internal'
      AND ur.role_id = v_admin_role_id
    FOR UPDATE OF u;

    IF v_bootstrap.id IS NULL THEN
        RAISE EXCEPTION 'SETUP_INVARIANT_ERROR: Expected bootstrap administrator account is missing.' USING ERRCODE = 'SOC04';
    END IF;
    IF v_bootstrap.is_active IS DISTINCT FROM TRUE
       OR v_bootstrap.must_change_password IS DISTINCT FROM TRUE
       OR pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_bootstrap.password_hash, 'UTF8')), 'hex') IS DISTINCT FROM v_bootstrap_hash_sha256 THEN
        RAISE EXCEPTION 'SETUP_INVARIANT_ERROR: Bootstrap administrator is not in a valid uninitialized state.' USING ERRCODE = 'SOC04';
    END IF;

    IF EXISTS (
        SELECT 1 FROM users u
        WHERE (LOWER(u.username) = LOWER(v_username) OR LOWER(u.email) = LOWER(v_email))
          AND u.id <> v_bootstrap.id
    ) THEN
        RAISE EXCEPTION 'SETUP_CONFLICT: An account with this username or email already exists.' USING ERRCODE = 'SOC02';
    END IF;

    IF EXISTS (
        SELECT 1 FROM user_password_history h
        WHERE h.user_id = v_bootstrap.id AND h.password_hash = p_password_hash
    ) THEN
        RAISE EXCEPTION 'PASSWORD_REUSE: Password hash already exists in password history.' USING ERRCODE = 'SOC03';
    END IF;

    UPDATE users u
    SET username = v_username,
        email = v_email,
        full_name = v_full_name,
        password_hash = p_password_hash,
        is_active = TRUE,
        failed_login_attempts = 0,
        locked_until = NULL,
        must_change_password = FALSE,
        token_version = u.token_version + 1,
        updated_at = v_now
    WHERE u.id = v_bootstrap.id
    RETURNING u.* INTO v_updated;

    INSERT INTO user_roles (user_id, role_id)
    VALUES (v_updated.id, v_admin_role_id)
    ON CONFLICT (user_id, role_id) DO NOTHING;

    INSERT INTO user_password_history (user_id, password_hash, created_at)
    VALUES (v_updated.id, p_password_hash, v_now);

    INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address, details, timestamp)
    VALUES (
        v_updated.id,
        'ADMIN_INITIAL_SETUP_COMPLETED',
        'USER',
        v_updated.id::text,
        NULL,
        pg_catalog.jsonb_build_object(
            'username', v_updated.username,
            'email', v_updated.email,
            'roles', pg_catalog.jsonb_build_array('ADMIN')
        ),
        v_now
    );

    UPDATE system_initialization s
    SET is_initialized = TRUE,
        initialization_provenance = 'LIVE_SETUP',
        initialized_at = v_now,
        initialized_by_user_id = v_updated.id,
        updated_at = v_now
    WHERE s.id = TRUE
      AND s.is_initialized = FALSE
      AND s.initialization_provenance = 'UNINITIALIZED';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'INITIALIZATION_ALREADY_COMPLETED: Failed to seal system_initialization.' USING ERRCODE = 'SOC01';
    END IF;

    RETURN QUERY SELECT
        v_updated.id, v_updated.username, v_updated.email, v_updated.full_name,
        v_updated.is_active, v_updated.failed_login_attempts, v_updated.locked_until,
        v_updated.last_login_at, v_updated.token_version, v_updated.must_change_password,
        v_updated.created_at, v_updated.updated_at;
END;
$$ LANGUAGE plpgsql;

-- 7. Pin search_path on All New & Existing Security Functions (Migration Schema First, pg_temp Last)
DO $$
DECLARE
    v_schema TEXT := pg_catalog.current_schema();
BEGIN
    EXECUTE pg_catalog.format('ALTER FUNCTION execute_initial_admin_setup(VARCHAR, VARCHAR, VARCHAR, VARCHAR) SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION system_initialization_immutable_trigger() SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION audit_logs_protected_action_trigger() SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION pre_init_protect_users_trigger() SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION pre_init_protect_assoc_and_history_trigger() SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION audit_logs_immutable_trigger() SET search_path = %I, pg_temp', v_schema);
    EXECUTE pg_catalog.format('ALTER FUNCTION incident_history_immutable_trigger() SET search_path = %I, pg_temp', v_schema);
END $$;

-- 8. Explicit Least-Privilege Enforcement
REVOKE ALL ON system_initialization FROM PUBLIC, soc_app;
GRANT SELECT ON system_initialization TO soc_app;

REVOKE ALL ON roles FROM PUBLIC, soc_app;
GRANT SELECT ON roles TO soc_app;

REVOKE ALL ON users FROM PUBLIC, soc_app;
GRANT SELECT, INSERT, UPDATE ON users TO soc_app;

REVOKE ALL ON user_roles FROM PUBLIC, soc_app;
GRANT SELECT, INSERT, DELETE ON user_roles TO soc_app;

REVOKE ALL ON user_password_history FROM PUBLIC, soc_app;
GRANT SELECT, INSERT ON user_password_history TO soc_app;

REVOKE ALL ON revoked_tokens FROM PUBLIC, soc_app;
GRANT SELECT, INSERT, DELETE ON revoked_tokens TO soc_app;

REVOKE ALL ON audit_logs FROM PUBLIC, soc_app;
GRANT SELECT, INSERT ON audit_logs TO soc_app;

-- Revoke trigger and setup function permissions from PUBLIC and soc_app
REVOKE ALL ON FUNCTION execute_initial_admin_setup(VARCHAR, VARCHAR, VARCHAR, VARCHAR) FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION system_initialization_immutable_trigger() FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION audit_logs_protected_action_trigger() FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION pre_init_protect_users_trigger() FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION pre_init_protect_assoc_and_history_trigger() FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION audit_logs_immutable_trigger() FROM PUBLIC, soc_app;
REVOKE ALL ON FUNCTION incident_history_immutable_trigger() FROM PUBLIC, soc_app;

-- Grant minimal onboarding permissions strictly to soc_setup when provisioned
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'soc_setup') THEN
        EXECUTE 'REVOKE ALL ON system_initialization, users, roles, user_roles, user_password_history, audit_logs, revoked_tokens FROM soc_setup';
        EXECUTE 'GRANT SELECT ON system_initialization, users, user_password_history TO soc_setup';
        EXECUTE 'GRANT EXECUTE ON FUNCTION execute_initial_admin_setup(VARCHAR, VARCHAR, VARCHAR, VARCHAR) TO soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION system_initialization_immutable_trigger() FROM soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION audit_logs_protected_action_trigger() FROM soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION pre_init_protect_users_trigger() FROM soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION pre_init_protect_assoc_and_history_trigger() FROM soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION audit_logs_immutable_trigger() FROM soc_setup';
        EXECUTE 'REVOKE ALL ON FUNCTION incident_history_immutable_trigger() FROM soc_setup';
    END IF;
END $$;
