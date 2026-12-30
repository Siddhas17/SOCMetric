mod common;

use chrono::{DateTime, Utc};
use common::{with_empty_schema_sandbox, with_test_sandbox};
use soc_backend::config::settings::{DatabaseConfig, Environment};
use soc_backend::database::{check_database_health, create_pool};
use soc_backend::utils::crypto::hash_password;
use sqlx::{Executor, Row};
use uuid::Uuid;

async fn apply_migrations_0001_to_0007(pool: &sqlx::PgPool) {
    let files = [
        include_str!("../migrations/0001_initial_schema.sql"),
        include_str!("../migrations/0002_auth_and_rbac.sql"),
        include_str!("../migrations/0003_security_hardening.sql"),
        include_str!("../migrations/0004_tighten_audit_log_permissions.sql"),
        include_str!("../migrations/0005_alerts_incidents_phase3.sql"),
        include_str!("../migrations/0006_protect_investigation_history.sql"),
        include_str!("../migrations/0007_evidence_preservation_and_relationship_integrity.sql"),
    ];
    for sql in files {
        pool.execute(sqlx::raw_sql(sql))
            .await
            .expect("Migrations 0001..0007 must apply cleanly");
    }
}

#[tokio::test]
async fn test_isolated_postgres_connection_and_migrations() {
    with_test_sandbox(|sandbox| async move {
        let runtime_pool = sandbox.runtime_pool().await;

        // 1. Verify runtime pool is isolated to soc_analytics_test & soc_app_test
        let current_db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&runtime_pool)
            .await
            .expect("Failed to query current_database");
        assert_eq!(current_db, "soc_analytics_test");

        let current_user: String = sqlx::query_scalar("SELECT current_user")
            .fetch_one(&runtime_pool)
            .await
            .expect("Failed to query current_user");
        assert_eq!(current_user, "soc_app_test");

        // 2. Verify all core + Phase 2.2 tables exist strictly inside ephemeral schema
        let expected_tables = vec![
            "users",
            "roles",
            "user_roles",
            "detection_sources",
            "detection_rules",
            "sla_policies",
            "incidents",
            "alerts",
            "incident_alerts",
            "incident_notes",
            "incident_timeline",
            "analyst_activities",
            "performance_metrics_snapshot",
            "anomaly_records",
            "forecast_records",
            "recommendations",
            "notifications",
            "audit_logs",
            "ingestion_jobs",
            "revoked_tokens",
            "user_password_history",
            "system_initialization",
            "_sqlx_migrations",
        ];

        let rows = sqlx::query(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = $1",
        )
        .bind(&sandbox.schema_name)
        .fetch_all(&sandbox.migrator_pool)
        .await
        .expect("Failed to query ephemeral schema tables");

        let existing_tables: Vec<String> = rows
            .into_iter()
            .map(|r| r.get::<String, _>("table_name"))
            .collect();

        for table in &expected_tables {
            assert!(
                existing_tables.contains(&table.to_string()),
                "Table '{}' missing from ephemeral schema '{}'",
                table,
                sandbox.schema_name
            );
        }

        // 3. Verify migrations 0001..0008 applied cleanly in sequential order
        let migration_rows = sqlx::query(
            "SELECT version, success FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(&sandbox.migrator_pool)
        .await
        .expect("Failed to query _sqlx_migrations");

        assert_eq!(migration_rows.len(), 8, "Expected exact migrations 0001..0008");
        for (idx, row) in migration_rows.iter().enumerate() {
            let version: i64 = row.get("version");
            let success: bool = row.get("success");
            assert_eq!(version, (idx + 1) as i64);
            assert!(success);
        }

        // 4. Verify initial UNINITIALIZED provenance state cleanly populated by 0008
        let init_row = sqlx::query(
            "SELECT is_initialized, initialization_provenance, initialized_at, initialized_by_user_id FROM system_initialization WHERE id = TRUE",
        )
        .fetch_one(&runtime_pool)
        .await
        .expect("system_initialization singleton must exist");
        assert!(!init_row.get::<bool, _>("is_initialized"));
        assert_eq!(
            init_row.get::<String, _>("initialization_provenance"),
            "UNINITIALIZED"
        );

        // 5. Verify database health probe reports healthy
        let health = check_database_health(&runtime_pool, Environment::Test).await;
        assert_eq!(health.status, "healthy");
        assert_eq!(health.database_name, Some("soc_analytics_test".to_string()));
        assert!(health.open_connections > 0);
    })
    .await;
}

#[tokio::test]
async fn test_invalid_database_configuration() {
    let invalid_config = DatabaseConfig {
        url: "postgres://invalid_user:invalid_pwd@127.0.0.1:54321/nonexistent_db".to_string(),
        migration_url: None,
        max_connections: 2,
        min_connections: 1,
        timeout_seconds: 1,
    };

    let pool_result = create_pool(&invalid_config).await;
    assert!(
        pool_result.is_err(),
        "Invalid DB configuration must return error"
    );
}

#[tokio::test]
async fn test_migration_0008_backfill_provenance_and_fail_closed_branches() {
    let mig_0008 = include_str!("../migrations/0008_auth_initialization_and_hardening.sql");

    // Branch 1: Valid ADMIN_INITIAL_SETUP_COMPLETED audit event preserves exact audit timestamp
    with_empty_schema_sandbox(|sandbox| async move {
        apply_migrations_0001_to_0007(&sandbox.migrator_pool).await;
        let new_hash = hash_password("StrongSetupAdmin2026!@#").unwrap();
        let admin_id: Uuid = sqlx::query_scalar(
            "UPDATE users SET username = 'sec_lead', email = 'sec_lead@soc.internal', password_hash = $1, must_change_password = false WHERE username = 'admin' RETURNING id",
        )
        .bind(&new_hash)
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();

        sqlx::query("INSERT INTO user_password_history (user_id, password_hash) VALUES ($1, $2)")
            .bind(admin_id)
            .bind(&new_hash)
            .execute(&sandbox.migrator_pool)
            .await
            .unwrap();

        let historical_ts = DateTime::parse_from_rfc3339("2026-06-15T10:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        sqlx::query(
            "INSERT INTO audit_logs (user_id, action, entity_type, entity_id, details, timestamp) VALUES ($1, 'ADMIN_INITIAL_SETUP_COMPLETED', 'USER', $2, jsonb_build_object('username', 'sec_lead', 'email', 'sec_lead@soc.internal', 'roles', jsonb_build_array('ADMIN')), $3)",
        )
        .bind(admin_id)
        .bind(admin_id.to_string())
        .bind(historical_ts)
        .execute(&sandbox.migrator_pool)
        .await
        .unwrap();

        sandbox
            .migrator_pool
            .execute(sqlx::raw_sql(mig_0008))
            .await
            .expect("0008 must succeed on valid AUDIT_EVENT state");

        let row = sqlx::query(
            "SELECT is_initialized, initialization_provenance, initialized_at, initialized_by_user_id FROM system_initialization WHERE id = TRUE",
        )
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();
        assert!(row.get::<bool, _>("is_initialized"));
        assert_eq!(row.get::<String, _>("initialization_provenance"), "AUDIT_EVENT");
        assert_eq!(row.get::<Option<DateTime<Utc>>, _>("initialized_at"), Some(historical_ts));
        assert_eq!(row.get::<Option<Uuid>, _>("initialized_by_user_id"), Some(admin_id));
    })
    .await;

    // Branch 2: Legacy bootstrap rotation infers LEGACY_INFERRED with NULL initialized_at (never fabricated)
    with_empty_schema_sandbox(|sandbox| async move {
        apply_migrations_0001_to_0007(&sandbox.migrator_pool).await;
        let rotated_hash = hash_password("LegacyRotatedAdmin2026!@#").unwrap();
        let admin_id: Uuid = sqlx::query_scalar(
            "UPDATE users SET password_hash = $1, must_change_password = false WHERE username = 'admin' RETURNING id",
        )
        .bind(&rotated_hash)
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();

        sqlx::query("INSERT INTO user_password_history (user_id, password_hash, created_at) VALUES ($1, $2, NOW() + INTERVAL '1 second')")
            .bind(admin_id)
            .bind(&rotated_hash)
            .execute(&sandbox.migrator_pool)
            .await
            .unwrap();

        sqlx::query(
            "INSERT INTO audit_logs (user_id, action, entity_type, entity_id, details, timestamp) VALUES ($1, 'PASSWORD_CHANGED', 'USER', $2, '{\"username\": \"admin\"}'::jsonb, NOW() + INTERVAL '2 seconds')",
        )
        .bind(admin_id)
        .bind(admin_id.to_string())
        .execute(&sandbox.migrator_pool)
        .await
        .unwrap();

        sandbox
            .migrator_pool
            .execute(sqlx::raw_sql(mig_0008))
            .await
            .expect("0008 must succeed on clean LEGACY_INFERRED state");

        let row = sqlx::query(
            "SELECT is_initialized, initialization_provenance, initialized_at, initialized_by_user_id FROM system_initialization WHERE id = TRUE",
        )
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();
        assert!(row.get::<bool, _>("is_initialized"));
        assert_eq!(row.get::<String, _>("initialization_provenance"), "LEGACY_INFERRED");
        assert!(row.get::<Option<DateTime<Utc>>, _>("initialized_at").is_none());
        assert_eq!(row.get::<Option<Uuid>, _>("initialized_by_user_id"), Some(admin_id));
    })
    .await;

    // Branch 3: Arbitrary extra ADMIN with untouched bootstrap admin FAILS CLOSED
    with_empty_schema_sandbox(|sandbox| async move {
        apply_migrations_0001_to_0007(&sandbox.migrator_pool).await;
        let rogue_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (username, email, password_hash, full_name, is_active, must_change_password) VALUES ('rogue_test_admin', 'rogue@soc.internal', $1, 'Rogue', true, false) RETURNING id",
        )
        .bind(hash_password("RogueExtraAdmin2026!@#").unwrap())
        .fetch_one(&sandbox.migrator_pool)
        .await
        .unwrap();
        let role_id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'ADMIN'")
            .fetch_one(&sandbox.migrator_pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
            .bind(rogue_id)
            .bind(role_id)
            .execute(&sandbox.migrator_pool)
            .await
            .unwrap();

        let res = sandbox.migrator_pool.execute(sqlx::raw_sql(mig_0008)).await;
        assert!(res.is_err(), "0008 must FAIL CLOSED when arbitrary ADMIN coexists with uninitialized bootstrap admin");
    })
    .await;
}
