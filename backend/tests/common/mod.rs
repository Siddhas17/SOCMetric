#![allow(dead_code)]

use axum::Router;
use chrono::Utc;
use futures_util::FutureExt;
use soc_backend::config::settings::{CorsConfig, JwtConfig};
use soc_backend::config::{AppConfig, DatabaseConfig, Environment};
use soc_backend::create_app;
use soc_backend::database::pool::{create_pool_with_search_path, run_migrations};
use soc_backend::database::DatabaseManager;
use soc_backend::AppState;
use sqlx::{Connection, PgConnection, PgPool, Row};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Instant;
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
pub struct IsolatedTestEnv {
    pub runtime_database_url: String,
    pub migration_database_url: String,
    pub setup_database_url: String,
    pub jwt_secret: String,
}

pub fn validate_ephemeral_schema_ident(schema: &str) -> Result<(), String> {
    if schema.len() != 41 || !schema.starts_with("test_soc_") {
        return Err(format!(
            "Refusing unsafe schema identifier '{}': must match ^test_soc_[0-9a-f]{{32}}$.",
            schema
        ));
    }
    let hex_part = &schema["test_soc_".len()..];
    if !hex_part.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return Err(format!(
            "Refusing unsafe schema identifier '{}': suffix contains non-hex characters.",
            schema
        ));
    }
    Ok(())
}

pub fn assert_non_production_env_from_lookup<F>(lookup: F) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    for key in ["APP_ENVIRONMENT", "RUST_ENV"] {
        if let Some(val) = lookup(key) {
            let norm = val.trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "production" | "prod" | "staging" | "stage") {
                return Err(format!(
                    "Integration tests refused: {} is set to '{}'.",
                    key, norm
                ));
            }
        }
    }
    Ok(())
}

fn parse_and_check_test_url(
    raw: &str,
    var_name: &str,
    expected_role: &str,
) -> Result<(String, String), String> {
    let parsed = Url::parse(raw)
        .map_err(|_| format!("{} is not a valid PostgreSQL connection URL.", var_name))?;

    match parsed.scheme() {
        "postgres" | "postgresql" => {}
        other => {
            return Err(format!(
                "{} must use postgres/postgresql scheme, got '{}'.",
                var_name, other
            ));
        }
    }

    let db_name = parsed.path().trim_start_matches('/').to_string();
    if db_name == "soc_analytics" || !db_name.ends_with("_test") || db_name != "soc_analytics_test"
    {
        return Err(format!(
            "{} must target dedicated test database 'soc_analytics_test', got '{}'.",
            var_name, db_name
        ));
    }

    let user = parsed.username().to_string();
    if user != expected_role {
        return Err(format!(
            "{} must use dedicated test role '{}', got '{}'.",
            var_name, expected_role, user
        ));
    }

    Ok((db_name, user))
}

pub fn load_isolated_test_env_from_lookup<F>(lookup: F) -> Result<IsolatedTestEnv, String>
where
    F: Fn(&str) -> Option<String>,
{
    assert_non_production_env_from_lookup(&lookup)?;

    let runtime_url = lookup("TEST_DATABASE_URL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "TEST_DATABASE_URL must be explicitly set for PostgreSQL integration tests (never falling back to .env or DATABASE_URL)."
                .to_string()
        })?;

    let migration_url = lookup("TEST_MIGRATION_DATABASE_URL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "TEST_MIGRATION_DATABASE_URL must be explicitly set for PostgreSQL integration tests."
                .to_string()
        })?;

    let setup_url = lookup("TEST_SETUP_DATABASE_URL")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "TEST_SETUP_DATABASE_URL must be explicitly set for PostgreSQL integration tests."
                .to_string()
        })?;

    let jwt_secret = lookup("TEST_JWT_SECRET")
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 32)
        .ok_or_else(|| {
            "TEST_JWT_SECRET must be explicitly set (>= 32 bytes) for integration tests."
                .to_string()
        })?;

    for forbidden_key in [
        "DATABASE_URL",
        "MIGRATION_DATABASE_URL",
        "SETUP_DATABASE_URL",
    ] {
        if let Some(prod_val) = lookup(forbidden_key) {
            let trimmed = prod_val.trim();
            if !trimmed.is_empty()
                && (trimmed == runtime_url || trimmed == migration_url || trimmed == setup_url)
            {
                return Err(format!(
                    "Test URL matches {} — refusing potential production/development database reuse.",
                    forbidden_key
                ));
            }
        }
    }

    parse_and_check_test_url(&runtime_url, "TEST_DATABASE_URL", "soc_app_test")?;
    parse_and_check_test_url(
        &migration_url,
        "TEST_MIGRATION_DATABASE_URL",
        "soc_migrator_test",
    )?;
    parse_and_check_test_url(&setup_url, "TEST_SETUP_DATABASE_URL", "soc_setup_test")?;

    Ok(IsolatedTestEnv {
        runtime_database_url: runtime_url,
        migration_database_url: migration_url,
        setup_database_url: setup_url,
        jwt_secret,
    })
}

pub fn load_isolated_test_env() -> IsolatedTestEnv {
    // Strictly reads process environment variables — never calls dotenvy::dotenv().
    load_isolated_test_env_from_lookup(|k| std::env::var(k).ok())
        .unwrap_or_else(|e| panic!("Isolated test configuration error: {}", e))
}

pub fn build_offline_test_app_config(db_url: String, jwt_secret: String) -> AppConfig {
    AppConfig {
        environment: "test".to_string(),
        env_mode: Environment::Test,
        host: "127.0.0.1".to_string(),
        port: 0,
        database: DatabaseConfig {
            url: db_url,
            migration_url: None,
            max_connections: 5,
            min_connections: 1,
            timeout_seconds: 5,
        },
        cors: CorsConfig {
            allowed_origins: vec!["http://localhost:5173".to_string()],
        },
        jwt: JwtConfig {
            secret: jwt_secret,
            expiration_hours: 1,
        },
        log_level: "warn".to_string(),
    }
}

pub struct TestSandbox {
    pub schema_name: String,
    pub search_path: String,
    pub app: Router,
    pub state: AppState,
    pub db_manager: Arc<DatabaseManager>,
    pub migrator_pool: PgPool,
    pub setup_pool: PgPool,
    keepalive_lock_conn: PgConnection,
    advisory_lock_key: i64,
}

impl TestSandbox {
    pub async fn runtime_pool(&self) -> PgPool {
        self.db_manager
            .get_pool()
            .await
            .expect("Isolated runtime DB pool must be connected")
    }

    pub async fn provision() -> Self {
        let env_cfg = load_isolated_test_env();
        let schema_name = format!("test_soc_{}", Uuid::new_v4().simple());
        validate_ephemeral_schema_ident(&schema_name).expect("Generated schema name must be valid");

        // 1. Dedicated unpooled test migrator connection holding the advisory lock for full sandbox lifetime
        let mut keepalive_lock_conn = PgConnection::connect(&env_cfg.migration_database_url)
            .await
            .expect("Failed to connect to soc_analytics_test as soc_migrator_test");

        let ident_row = sqlx::query("SELECT current_database() AS db, current_user AS role_name")
            .fetch_one(&mut keepalive_lock_conn)
            .await
            .expect("Failed to inspect test migrator session identity");
        let actual_db: String = ident_row.get("db");
        let actual_role: String = ident_row.get("role_name");
        assert_eq!(
            actual_db, "soc_analytics_test",
            "Refusing to run tests outside soc_analytics_test"
        );
        assert_eq!(
            actual_role, "soc_migrator_test",
            "Refusing schema provisioning without dedicated soc_migrator_test role"
        );

        // Verify uuid-ossp is pre-installed in dedicated `extensions` schema and `public` is clean/locked down
        let ext_schema: Option<String> = sqlx::query_scalar(
            "SELECT n.nspname FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'uuid-ossp'",
        )
        .fetch_optional(&mut keepalive_lock_conn)
        .await
        .expect("Failed to inspect pg_extension for uuid-ossp");

        assert_eq!(
            ext_schema.as_deref(),
            Some("extensions"),
            "Extension 'uuid-ossp' must be pre-installed strictly in dedicated 'extensions' schema on soc_analytics_test"
        );

        let public_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_one(&mut keepalive_lock_conn)
        .await
        .expect("Failed to verify public schema cleanliness");
        assert_eq!(
            public_tables, 0,
            "soc_analytics_test.public must contain 0 application/migration tables"
        );

        let (public_acl_explicit, public_acl_grants): (bool, i64) = sqlx::query_as(
            r#"
            SELECT n.nspacl IS NOT NULL,
                   (
                       SELECT COUNT(*)
                       FROM pg_catalog.aclexplode(
                           COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
                       ) AS a
                       WHERE a.grantee = 0
                         AND a.privilege_type IN ('CREATE', 'USAGE')
                   )
            FROM pg_catalog.pg_namespace n
            WHERE n.nspname = 'public'
            "#,
        )
        .fetch_one(&mut keepalive_lock_conn)
        .await
        .expect("Failed to inspect PUBLIC ACL revocation on schema public");
        assert!(
            public_acl_explicit,
            "soc_analytics_test.public must have an explicit non-NULL schema ACL"
        );
        assert_eq!(
            public_acl_grants, 0,
            "PUBLIC (grantee OID 0) must hold zero CREATE or USAGE ACL entries on schema public"
        );

        for role_name in ["soc_migrator_test", "soc_app_test", "soc_setup_test"] {
            let (has_create, has_usage): (bool, bool) = sqlx::query_as(
                r#"
                SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'),
                       pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                FROM pg_catalog.pg_roles r
                CROSS JOIN pg_catalog.pg_namespace n
                WHERE r.rolname = $1
                  AND n.nspname = 'public'
                "#,
            )
            .bind(role_name)
            .fetch_one(&mut keepalive_lock_conn)
            .await
            .expect("Failed to verify concrete role effective privileges on schema public");
            assert!(
                !has_create,
                "Role '{}' must not hold effective CREATE privilege on schema public",
                role_name
            );
            assert!(
                !has_usage,
                "Role '{}' must not hold effective USAGE privilege on schema public",
                role_name
            );
        }

        // Compute deterministic 64-bit advisory lock key and acquire on unpooled keepalive connection
        let advisory_lock_key: i64 = sqlx::query_scalar(
            "SELECT ('x' || substr(pg_catalog.md5($1), 1, 16))::bit(64)::bigint",
        )
        .bind(&schema_name)
        .fetch_one(&mut keepalive_lock_conn)
        .await
        .expect("Failed to compute 64-bit advisory lock key");

        sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
            .bind(advisory_lock_key)
            .execute(&mut keepalive_lock_conn)
            .await
            .expect("Failed to acquire schema advisory lock");

        // Provision isolated schema and mark creation timestamp in comment for orphan sweeper
        sqlx::query(&format!("CREATE SCHEMA \"{}\"", schema_name))
            .execute(&mut keepalive_lock_conn)
            .await
            .expect("Failed to create ephemeral test schema");

        let comment_sql = format!(
            "COMMENT ON SCHEMA \"{}\" IS 'created_at={}'",
            schema_name,
            Utc::now().to_rfc3339()
        );
        sqlx::query(&comment_sql)
            .execute(&mut keepalive_lock_conn)
            .await
            .expect("Failed to record creation metadata comment on test schema");

        sqlx::query(&format!(
            "GRANT USAGE ON SCHEMA \"{}\" TO soc_app_test, soc_setup_test",
            schema_name
        ))
        .execute(&mut keepalive_lock_conn)
        .await
        .expect("Failed to grant USAGE on ephemeral schema to test roles");

        sqlx::query(&format!(
            "REVOKE CREATE ON SCHEMA \"{}\" FROM PUBLIC, soc_app_test, soc_setup_test",
            schema_name
        ))
        .execute(&mut keepalive_lock_conn)
        .await
        .expect("Failed to lock down CREATE on ephemeral schema");

        // 2. Configure schema-pinned migrator pool independently (`public` excluded completely)
        let search_path = format!("{}, extensions, pg_temp", schema_name);
        let mig_cfg = DatabaseConfig {
            url: env_cfg.migration_database_url.clone(),
            migration_url: None,
            max_connections: 3,
            min_connections: 1,
            timeout_seconds: 10,
        };
        let migrator_pool = create_pool_with_search_path(&mig_cfg, Some(&search_path))
            .await
            .expect("Failed to create isolated test migrator pool");

        let mig_schema: String = sqlx::query_scalar("SELECT pg_catalog.current_schema()")
            .fetch_one(&migrator_pool)
            .await
            .expect("Failed to verify migrator current_schema()");
        assert_eq!(mig_schema, schema_name);

        let mig_schemas: Vec<String> =
            sqlx::query_scalar("SELECT pg_catalog.current_schemas(false)")
                .fetch_one(&migrator_pool)
                .await
                .expect("Failed to verify migrator current_schemas");
        assert_eq!(
            mig_schemas.first().map(String::as_str),
            Some(schema_name.as_str())
        );
        assert!(!mig_schemas.iter().any(|s| s == "public"));

        run_migrations(&migrator_pool)
            .await
            .expect("Failed to apply migrations 0001..0008 inside ephemeral schema");

        // Mirror soc_app & soc_setup least-privilege grants inside ephemeral schema for test roles
        Self::apply_isolated_test_role_grants(&migrator_pool, &schema_name).await;

        // Confirm _sqlx_migrations and application tables live strictly inside schema_name, zero extensions leaked
        let mig_table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = $1 AND table_name = '_sqlx_migrations'",
        )
        .bind(&schema_name)
        .fetch_one(&migrator_pool)
        .await
        .unwrap();
        assert_eq!(
            mig_table_count, 1,
            "_sqlx_migrations must exist inside ephemeral schema"
        );

        let leaked_ext_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE n.nspname = $1",
        )
        .bind(&schema_name)
        .fetch_one(&migrator_pool)
        .await
        .unwrap();
        assert_eq!(
            leaked_ext_count, 0,
            "Extension objects must not be installed in ephemeral schema"
        );

        let post_public_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_one(&migrator_pool)
        .await
        .unwrap();
        assert_eq!(
            post_public_tables, 0,
            "No tables may leak into public schema"
        );

        // 3. Configure runtime pool independently via DatabaseManager
        let app_config =
            build_offline_test_app_config(env_cfg.runtime_database_url.clone(), env_cfg.jwt_secret);
        let db_manager = DatabaseManager::new_with_options(
            app_config.database.clone(),
            Environment::Test,
            Some(search_path.clone()),
        )
        .await;

        let runtime_pool = db_manager
            .get_pool()
            .await
            .expect("Runtime test pool must connect");
        let rt_ident = sqlx::query(
            "SELECT current_database() AS db, current_user AS role_name, pg_catalog.current_schema() AS schema_name",
        )
        .fetch_one(&runtime_pool)
        .await
        .expect("Failed to verify runtime pool identity");
        assert_eq!(rt_ident.get::<String, _>("db"), "soc_analytics_test");
        assert_eq!(rt_ident.get::<String, _>("role_name"), "soc_app_test");
        assert_eq!(rt_ident.get::<String, _>("schema_name"), schema_name);

        let expected_users_oid: i64 = sqlx::query_scalar(
            "SELECT c.oid::bigint FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relname = 'users'",
        )
        .bind(&schema_name)
        .fetch_one(&migrator_pool)
        .await
        .unwrap();
        let resolved_users_oid: i64 =
            sqlx::query_scalar("SELECT pg_catalog.to_regclass('users')::oid::bigint")
                .fetch_one(&runtime_pool)
                .await
                .unwrap();
        assert_eq!(
            resolved_users_oid, expected_users_oid,
            "Runtime pool must resolve tables inside the exact ephemeral schema"
        );

        let state = AppState {
            db: Arc::clone(&db_manager),
            config: app_config,
            start_time: Instant::now(),
        };
        let app = create_app(state.clone());

        // 4. Configure schema-pinned setup pool (`soc_setup_test`)
        let setup_cfg = DatabaseConfig {
            url: env_cfg.setup_database_url,
            migration_url: None,
            max_connections: 2,
            min_connections: 1,
            timeout_seconds: 10,
        };
        let setup_pool = create_pool_with_search_path(&setup_cfg, Some(&search_path))
            .await
            .expect("Failed to create isolated test setup pool");

        let setup_ident = sqlx::query(
            "SELECT current_database() AS db, current_user AS role_name, pg_catalog.current_schema() AS schema_name",
        )
        .fetch_one(&setup_pool)
        .await
        .expect("Failed to verify setup pool identity");
        assert_eq!(setup_ident.get::<String, _>("db"), "soc_analytics_test");
        assert_eq!(setup_ident.get::<String, _>("role_name"), "soc_setup_test");
        assert_eq!(setup_ident.get::<String, _>("schema_name"), schema_name);

        Self {
            schema_name,
            search_path,
            app,
            state,
            db_manager,
            migrator_pool,
            setup_pool,
            keepalive_lock_conn,
            advisory_lock_key,
        }
    }

    async fn apply_isolated_test_role_grants(migrator_pool: &PgPool, schema: &str) {
        let grant_statements = [
            format!(
                "REVOKE ALL ON ALL TABLES IN SCHEMA \"{}\" FROM PUBLIC, soc_app_test, soc_setup_test, soc_app, soc_setup",
                schema
            ),
            format!(
                "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA \"{}\" FROM PUBLIC, soc_app_test, soc_setup_test, soc_app, soc_setup",
                schema
            ),
            format!(
                "GRANT SELECT ON \"{}\".system_initialization, \"{}\".roles TO soc_app_test",
                schema, schema
            ),
            format!(
                "GRANT SELECT, INSERT, UPDATE ON \"{}\".users, \"{}\".alerts, \"{}\".incidents TO soc_app_test",
                schema, schema, schema
            ),
            format!(
                "GRANT SELECT, INSERT, DELETE ON \"{}\".user_roles, \"{}\".revoked_tokens, \"{}\".incident_alerts TO soc_app_test",
                schema, schema, schema
            ),
            format!(
                "GRANT SELECT, INSERT ON \"{}\".user_password_history, \"{}\".audit_logs, \"{}\".incident_timeline, \"{}\".incident_notes TO soc_app_test",
                schema, schema, schema, schema
            ),
            format!(
                "GRANT SELECT ON \"{}\".system_initialization, \"{}\".users, \"{}\".user_password_history TO soc_setup_test",
                schema, schema, schema
            ),
            format!(
                "GRANT EXECUTE ON FUNCTION \"{}\".execute_initial_admin_setup(VARCHAR, VARCHAR, VARCHAR, VARCHAR) TO soc_setup_test",
                schema
            ),
        ];

        for stmt in &grant_statements {
            sqlx::query(stmt)
                .execute(migrator_pool)
                .await
                .unwrap_or_else(|e| {
                    panic!("Failed applying isolated test grant '{}': {}", stmt, e)
                });
        }
    }

    pub async fn ensure_initialized(&self) {
        if soc_backend::repositories::UserRepository::is_setup_required(&self.setup_pool)
            .await
            .unwrap_or(false)
        {
            self.complete_setup_as_setup_role(
                "sandbox_init_admin",
                "sandbox_init_admin@soc.internal",
                "Sandbox Init Admin",
                "SandboxInitAdmin2026!@#",
            )
            .await;
        }
    }

    pub async fn complete_setup_as_setup_role(
        &self,
        username: &str,
        email: &str,
        full_name: &str,
        password: &str,
    ) -> soc_backend::models::UserResponse {
        let input = soc_backend::models::SetupAdminInput {
            username: username.to_string(),
            email: email.to_string(),
            password: password.to_string(),
            confirm_password: password.to_string(),
            full_name: full_name.to_string(),
        };
        let (user, _) = soc_backend::repositories::UserRepository::setup_initial_admin(
            &self.setup_pool,
            &input,
        )
        .await
        .expect("Initial admin setup must succeed inside isolated sandbox");
        user
    }

    pub async fn teardown(mut self) -> Result<(), String> {
        assert_non_production_env_from_lookup(|k| std::env::var(k).ok())?;
        validate_ephemeral_schema_ident(&self.schema_name)?;

        self.db_manager.shutdown().await;
        self.setup_pool.close().await;
        self.migrator_pool.close().await;

        let ident_row = sqlx::query("SELECT current_database() AS db, current_user AS role_name")
            .fetch_one(&mut self.keepalive_lock_conn)
            .await
            .map_err(|e| format!("Teardown identity verification failed: {}", e))?;
        let db_name: String = ident_row.get("db");
        let role_name: String = ident_row.get("role_name");
        if db_name != "soc_analytics_test" || role_name != "soc_migrator_test" {
            return Err(format!(
                "Refusing schema cleanup on unexpected target db='{}' role='{}'",
                db_name, role_name
            ));
        }

        let drop_sql = format!("DROP SCHEMA IF EXISTS \"{}\" CASCADE", self.schema_name);
        sqlx::query(&drop_sql)
            .execute(&mut self.keepalive_lock_conn)
            .await
            .map_err(|e| {
                format!(
                    "Failed dropping ephemeral schema '{}': {}",
                    self.schema_name, e
                )
            })?;

        let _ = sqlx::query("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(self.advisory_lock_key)
            .execute(&mut self.keepalive_lock_conn)
            .await;

        let _ = self.keepalive_lock_conn.close().await;
        Ok(())
    }
}

pub struct EmptySchemaSandbox {
    pub schema_name: String,
    pub search_path: String,
    pub migrator_pool: PgPool,
    keepalive_lock_conn: PgConnection,
    advisory_lock_key: i64,
}

impl EmptySchemaSandbox {
    pub async fn provision() -> Self {
        let env_cfg = load_isolated_test_env();
        let schema_name = format!("test_soc_{}", Uuid::new_v4().simple());
        validate_ephemeral_schema_ident(&schema_name).expect("Generated schema name must be valid");

        let mut keepalive_lock_conn = PgConnection::connect(&env_cfg.migration_database_url)
            .await
            .expect("Failed to connect to soc_analytics_test as soc_migrator_test");

        let ident_row = sqlx::query("SELECT current_database() AS db, current_user AS role_name")
            .fetch_one(&mut keepalive_lock_conn)
            .await
            .unwrap();
        assert_eq!(ident_row.get::<String, _>("db"), "soc_analytics_test");
        assert_eq!(ident_row.get::<String, _>("role_name"), "soc_migrator_test");

        let ext_schema: Option<String> = sqlx::query_scalar(
            "SELECT n.nspname FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'uuid-ossp'",
        )
        .fetch_optional(&mut keepalive_lock_conn)
        .await
        .unwrap();
        assert_eq!(ext_schema.as_deref(), Some("extensions"));

        let advisory_lock_key: i64 = sqlx::query_scalar(
            "SELECT ('x' || substr(pg_catalog.md5($1), 1, 16))::bit(64)::bigint",
        )
        .bind(&schema_name)
        .fetch_one(&mut keepalive_lock_conn)
        .await
        .unwrap();

        sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
            .bind(advisory_lock_key)
            .execute(&mut keepalive_lock_conn)
            .await
            .unwrap();

        sqlx::query(&format!("CREATE SCHEMA \"{}\"", schema_name))
            .execute(&mut keepalive_lock_conn)
            .await
            .unwrap();

        sqlx::query(&format!(
            "COMMENT ON SCHEMA \"{}\" IS 'created_at={}'",
            schema_name,
            Utc::now().to_rfc3339()
        ))
        .execute(&mut keepalive_lock_conn)
        .await
        .unwrap();

        let search_path = format!("{}, extensions, pg_temp", schema_name);
        let mig_cfg = DatabaseConfig {
            url: env_cfg.migration_database_url,
            migration_url: None,
            max_connections: 2,
            min_connections: 1,
            timeout_seconds: 10,
        };
        let migrator_pool = create_pool_with_search_path(&mig_cfg, Some(&search_path))
            .await
            .unwrap();

        Self {
            schema_name,
            search_path,
            migrator_pool,
            keepalive_lock_conn,
            advisory_lock_key,
        }
    }

    pub async fn teardown(mut self) -> Result<(), String> {
        assert_non_production_env_from_lookup(|k| std::env::var(k).ok())?;
        validate_ephemeral_schema_ident(&self.schema_name)?;
        self.migrator_pool.close().await;

        let ident_row = sqlx::query("SELECT current_database() AS db, current_user AS role_name")
            .fetch_one(&mut self.keepalive_lock_conn)
            .await
            .map_err(|e| format!("Teardown identity verification failed: {}", e))?;
        if ident_row.get::<String, _>("db") != "soc_analytics_test"
            || ident_row.get::<String, _>("role_name") != "soc_migrator_test"
        {
            return Err("Refusing schema cleanup outside soc_analytics_test".to_string());
        }

        sqlx::query(&format!(
            "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
            self.schema_name
        ))
        .execute(&mut self.keepalive_lock_conn)
        .await
        .map_err(|e| format!("Failed dropping schema: {}", e))?;
        let _ = sqlx::query("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(self.advisory_lock_key)
            .execute(&mut self.keepalive_lock_conn)
            .await;
        let _ = self.keepalive_lock_conn.close().await;
        Ok(())
    }
}

pub async fn with_empty_schema_sandbox<F, Fut>(test_fn: F)
where
    F: FnOnce(Arc<EmptySchemaSandbox>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let sandbox = Arc::new(EmptySchemaSandbox::provision().await);
    let result = AssertUnwindSafe(test_fn(Arc::clone(&sandbox)))
        .catch_unwind()
        .await;
    let owned = Arc::try_unwrap(sandbox).unwrap_or_else(|_| {
        panic!("Test left dangling Arc references to EmptySchemaSandbox before teardown")
    });
    let cleanup_res = owned.teardown().await;
    if let Err(p) = result {
        let _ = cleanup_res;
        std::panic::resume_unwind(p);
    }
    cleanup_res.expect("Empty test schema cleanup failed");
}

/// Runs an isolated integration test inside a freshly provisioned ephemeral schema and
/// ensures asynchronous cleanup executes on both normal return and test panic.
pub async fn with_test_sandbox<F, Fut>(test_fn: F)
where
    F: FnOnce(Arc<TestSandbox>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let sandbox = Arc::new(TestSandbox::provision().await);
    let result = AssertUnwindSafe(test_fn(Arc::clone(&sandbox)))
        .catch_unwind()
        .await;

    let owned = Arc::try_unwrap(sandbox).unwrap_or_else(|_| {
        panic!("Test left dangling Arc references to TestSandbox before teardown")
    });
    let cleanup_res = owned.teardown().await;

    if let Err(panic_payload) = result {
        if let Err(err) = cleanup_res {
            eprintln!("Test cleanup error after test panic: {}", err);
        }
        std::panic::resume_unwind(panic_payload);
    }

    cleanup_res.expect("Ephemeral test schema cleanup failed");
}

/// Reclaims orphaned ephemeral test schemas left behind by interrupted (`SIGKILL`) test processes.
/// Uses ONLY `TEST_MIGRATION_DATABASE_URL`, verifies database & role, skips actively locked schemas,
/// and refuses any non-generated schema name (`public`, `extensions`, etc.).
pub async fn cleanup_orphan_test_schemas(min_age_minutes: i64) -> Result<Vec<String>, String> {
    let env_cfg = load_isolated_test_env_from_lookup(|k| std::env::var(k).ok())?;
    let mut conn = PgConnection::connect(&env_cfg.migration_database_url)
        .await
        .map_err(|e| format!("Orphan cleanup connection failed: {}", e))?;

    let ident_row = sqlx::query("SELECT current_database() AS db, current_user AS role_name")
        .fetch_one(&mut conn)
        .await
        .map_err(|e| format!("Orphan cleanup identity check failed: {}", e))?;
    let db_name: String = ident_row.get("db");
    let role_name: String = ident_row.get("role_name");

    if db_name != "soc_analytics_test" || role_name != "soc_migrator_test" {
        return Err(format!(
            "Refusing orphan schema cleanup on unexpected target db='{}' role='{}'",
            db_name, role_name
        ));
    }

    let candidates = sqlx::query(
        r#"
        SELECT n.nspname,
               pg_catalog.obj_description(n.oid, 'pg_namespace') AS schema_comment,
               ('x' || substr(pg_catalog.md5(n.nspname), 1, 16))::bit(64)::bigint AS lock_key
        FROM pg_catalog.pg_namespace n
        WHERE n.nspname ~ '^test_soc_[0-9a-f]{32}$'
          AND n.nspowner = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user)
        "#,
    )
    .fetch_all(&mut conn)
    .await
    .map_err(|e| format!("Failed querying orphan test schemas: {}", e))?;

    let mut dropped = Vec::new();
    let now = Utc::now();

    for row in candidates {
        let name: String = row.get("nspname");
        let comment: Option<String> = row.get("schema_comment");
        let lock_key: i64 = row.get("lock_key");

        if validate_ephemeral_schema_ident(&name).is_err() {
            continue;
        }

        if let Some(ref c) = comment {
            if let Some(ts_str) = c.strip_prefix("created_at=") {
                if let Ok(created_at) = chrono::DateTime::parse_from_rfc3339(ts_str) {
                    let age_mins = now
                        .signed_duration_since(created_at.with_timezone(&Utc))
                        .num_minutes();
                    if age_mins < min_age_minutes {
                        continue;
                    }
                }
            }
        }

        let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(lock_key)
            .fetch_one(&mut conn)
            .await
            .unwrap_or(false);
        if !acquired {
            // Held by a live concurrent test process; skip safely
            continue;
        }

        let drop_res = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{}\" CASCADE", name))
            .execute(&mut conn)
            .await;

        let _ = sqlx::query("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(lock_key)
            .execute(&mut conn)
            .await;

        drop_res.map_err(|e| format!("Failed dropping orphan schema '{}': {}", name, e))?;
        dropped.push(name);
    }

    let _ = conn.close().await;
    Ok(dropped)
}
