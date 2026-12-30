mod common;

use common::{
    assert_non_production_env_from_lookup, load_isolated_test_env_from_lookup,
    validate_ephemeral_schema_ident,
};
use soc_backend::config::{AppConfig, Environment, SetupConfig};
use std::collections::HashMap;

fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (k, v) in entries {
        map.insert((*k).to_string(), (*v).to_string());
    }
    move |key: &str| map.get(key).cloned()
}

#[test]
fn test_development_config_loading_from_memory_without_dotenv() {
    let lookup = map_lookup(&[
        ("APP_ENVIRONMENT", "development"),
        (
            "DATABASE_URL",
            "postgres://soc_app:dev_only_local_pass@127.0.0.1:5432/soc_analytics",
        ),
        ("JWT_SECRET", "dev_local_only_secret_123456"),
    ]);

    let config = AppConfig::from_env_lookup(lookup).expect("Valid dev config must parse");
    assert_eq!(config.env_mode, Environment::Development);
    assert_eq!(config.environment, "development");
    assert!(config.port > 0);
    assert!(config.database.max_connections >= config.database.min_connections);
    assert_eq!(config.cors.allowed_origins.len(), 2);

    // Ensure Debug output redacts secrets and DB passwords
    let dbg = format!("{:?}", config);
    assert!(!dbg.contains("dev_only_local_pass"));
    assert!(!dbg.contains("dev_local_only_secret_123456"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("soc_app:****@127.0.0.1:5432/soc_analytics"));
}

#[test]
fn test_cors_origins_parsing() {
    let lookup = map_lookup(&[
        ("APP_ENVIRONMENT", "development"),
        (
            "DATABASE_URL",
            "postgres://soc_app:dev_only_local_pass@127.0.0.1:5432/soc_analytics",
        ),
        ("JWT_SECRET", "dev_local_only_secret_123456"),
        (
            "CORS_ALLOWED_ORIGINS",
            "http://localhost:5173, http://127.0.0.1:3000, https://soc.internal ",
        ),
    ]);

    let config = AppConfig::from_env_lookup(lookup).expect("Config should parse custom CORS");
    assert_eq!(config.cors.allowed_origins.len(), 3);
    assert_eq!(config.cors.allowed_origins[0], "http://localhost:5173");
    assert_eq!(config.cors.allowed_origins[1], "http://127.0.0.1:3000");
    assert_eq!(config.cors.allowed_origins[2], "https://soc.internal");
}

#[test]
fn test_production_config_fails_closed_on_missing_or_weak_secrets() {
    // 1. Missing JWT_SECRET / DATABASE_URL
    assert!(AppConfig::from_env_lookup(map_lookup(&[("APP_ENVIRONMENT", "production")])).is_err());

    // 2. Weak short JWT_SECRET
    assert!(AppConfig::from_env_lookup(map_lookup(&[
        ("APP_ENVIRONMENT", "production"),
        (
            "DATABASE_URL",
            "postgres://soc_app:real_prod_pw@db.internal:5432/soc_analytics"
        ),
        ("JWT_SECRET", "too_short"),
        ("CORS_ALLOWED_ORIGINS", "https://soc.internal"),
    ]))
    .is_err());

    // 3. Placeholder JWT_SECRET rejected in production
    assert!(AppConfig::from_env_lookup(map_lookup(&[
        ("APP_ENVIRONMENT", "production"),
        (
            "DATABASE_URL",
            "postgres://soc_app:real_prod_pw@db.internal:5432/soc_analytics"
        ),
        (
            "JWT_SECRET",
            "CHANGE_THIS_IN_PRODUCTION_98765432101234567890"
        ),
        ("CORS_ALLOWED_ORIGINS", "https://soc.internal"),
    ]))
    .is_err());

    // 4. Wildcard CORS rejected in production
    assert!(AppConfig::from_env_lookup(map_lookup(&[
        ("APP_ENVIRONMENT", "production"),
        (
            "DATABASE_URL",
            "postgres://soc_app:real_prod_pw@db.internal:5432/soc_analytics"
        ),
        ("JWT_SECRET", "x9K!mP2$vL8@qR5#wZ3&nB7*tF4^jH6+yD0="),
        ("CORS_ALLOWED_ORIGINS", "*"),
    ]))
    .is_err());

    // 5. Missing CORS in production
    assert!(AppConfig::from_env_lookup(map_lookup(&[
        ("APP_ENVIRONMENT", "production"),
        (
            "DATABASE_URL",
            "postgres://soc_app:real_prod_pw@db.internal:5432/soc_analytics"
        ),
        ("JWT_SECRET", "x9K!mP2$vL8@qR5#wZ3&nB7*tF4^jH6+yD0="),
    ]))
    .is_err());

    // 6. Valid production config succeeds
    let prod = AppConfig::from_env_lookup(map_lookup(&[
        ("APP_ENVIRONMENT", "production"),
        (
            "DATABASE_URL",
            "postgres://soc_app:real_prod_pw@db.internal:5432/soc_analytics",
        ),
        ("JWT_SECRET", "x9K!mP2$vL8@qR5#wZ3&nB7*tF4^jH6+yD0="),
        ("CORS_ALLOWED_ORIGINS", "https://soc.internal"),
    ]))
    .expect("Strong production config must load cleanly");
    assert_eq!(prod.env_mode, Environment::Production);
    assert_eq!(prod.log_level, "info,soc_backend=info,tower_http=info");
}

#[test]
fn test_setup_config_refuses_fallback_or_runtime_roles() {
    // Missing SETUP_DATABASE_URL even when DATABASE_URL and MIGRATION_DATABASE_URL exist
    assert!(SetupConfig::from_env_lookup(map_lookup(&[
        (
            "DATABASE_URL",
            "postgres://soc_app:x@localhost:5432/soc_analytics"
        ),
        (
            "MIGRATION_DATABASE_URL",
            "postgres://soc_migrator:y@localhost:5432/soc_analytics"
        ),
    ]))
    .is_err());

    // Refuses soc_app or soc_migrator role inside SETUP_DATABASE_URL
    assert!(SetupConfig::from_env_lookup(map_lookup(&[(
        "SETUP_DATABASE_URL",
        "postgres://soc_app:x@localhost:5432/soc_analytics",
    )]))
    .is_err());

    assert!(SetupConfig::from_env_lookup(map_lookup(&[(
        "SETUP_DATABASE_URL",
        "postgres://soc_migrator:x@localhost:5432/soc_analytics",
    )]))
    .is_err());

    // Refuses non-allowlisted arbitrary roles as well (allowlist: soc_setup | soc_setup_test)
    assert!(SetupConfig::from_env_lookup(map_lookup(&[(
        "SETUP_DATABASE_URL",
        "postgres://arbitrary_operator:x@localhost:5432/soc_analytics",
    )]))
    .is_err());

    // Accepts dedicated soc_setup role distinct from DATABASE_URL
    let setup = SetupConfig::from_env_lookup(map_lookup(&[
        (
            "SETUP_DATABASE_URL",
            "postgres://soc_setup:setup_pw@localhost:5432/soc_analytics",
        ),
        (
            "DATABASE_URL",
            "postgres://soc_app:app_pw@localhost:5432/soc_analytics",
        ),
    ]))
    .expect("Dedicated soc_setup config must load");
    let dbg = format!("{:?}", setup);
    assert!(!dbg.contains("setup_pw"));
}

#[test]
fn test_setup_config_does_not_load_ordinary_dotenv_fallback() {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _lock = ENV_LOCK.lock().expect("ENV_LOCK should not be poisoned");

    struct EnvAndDirGuard {
        orig_dir: PathBuf,
        orig_setup_url: Option<String>,
        temp_dir: PathBuf,
    }

    impl Drop for EnvAndDirGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.orig_dir);
            match &self.orig_setup_url {
                Some(v) => std::env::set_var("SETUP_DATABASE_URL", v),
                None => std::env::remove_var("SETUP_DATABASE_URL"),
            }
            let _ = std::fs::remove_dir_all(&self.temp_dir);
        }
    }

    let orig_dir = std::env::current_dir().expect("Current working directory must resolve");
    let orig_setup_url = std::env::var("SETUP_DATABASE_URL").ok();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock valid")
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!(
        "soc_setup_dotenv_isolation_{}_{}",
        std::process::id(),
        nonce
    ));
    std::fs::create_dir_all(&temp_dir).expect("Must create temp dir for dotenv isolation test");
    std::fs::write(
        temp_dir.join(".env"),
        "SETUP_DATABASE_URL=postgres://soc_setup:dotenv_should_not_load@localhost:5432/soc_analytics\n\
         DATABASE_URL=postgres://soc_app:dotenv_app_pw@localhost:5432/soc_analytics\n",
    )
    .expect("Must write temp .env file");

    let _guard = EnvAndDirGuard {
        orig_dir,
        orig_setup_url,
        temp_dir: temp_dir.clone(),
    };

    std::env::set_current_dir(&temp_dir).expect("Must switch cwd to temp dir");
    std::env::remove_var("SETUP_DATABASE_URL");

    // 1. Both process_env and from_env must fail when SETUP_DATABASE_URL is absent from process env,
    // even when .env in current working directory defines SETUP_DATABASE_URL.
    let err_proc = SetupConfig::from_process_env().expect_err("Missing process env must fail");
    let err_alias = SetupConfig::from_env().expect_err("SetupConfig::from_env must not read .env");
    assert!(!err_proc.contains("dotenv_should_not_load"));
    assert!(!err_alias.contains("dotenv_should_not_load"));
    assert!(
        std::env::var("SETUP_DATABASE_URL").is_err(),
        ".env variables must never be injected into the process environment"
    );

    // 2. When explicitly set in process env, SetupConfig loads process value rather than .env value
    std::env::set_var(
        "SETUP_DATABASE_URL",
        "postgres://soc_setup:process_scoped_pw@localhost:5432/soc_analytics",
    );
    let cfg = SetupConfig::from_process_env().expect("Process-scoped SETUP_DATABASE_URL must load");
    assert!(cfg.setup_database_url.contains("process_scoped_pw"));
    assert!(!cfg.setup_database_url.contains("dotenv_should_not_load"));
}

#[test]
fn test_isolated_test_harness_guards_and_schema_identifier_validation() {
    assert!(assert_non_production_env_from_lookup(map_lookup(&[(
        "APP_ENVIRONMENT",
        "production"
    )]))
    .is_err());
    assert!(assert_non_production_env_from_lookup(map_lookup(&[("RUST_ENV", "staging")])).is_err());
    assert!(
        assert_non_production_env_from_lookup(map_lookup(&[("APP_ENVIRONMENT", "test")])).is_ok()
    );

    // Missing TEST_* variables fail closed even when DATABASE_URL is present
    assert!(load_isolated_test_env_from_lookup(map_lookup(&[(
        "DATABASE_URL",
        "postgres://soc_app:pw@localhost:5432/soc_analytics",
    )]))
    .is_err());

    // Reject targeting soc_analytics instead of soc_analytics_test
    assert!(load_isolated_test_env_from_lookup(map_lookup(&[
        (
            "TEST_DATABASE_URL",
            "postgres://soc_app_test:pw1@localhost:5432/soc_analytics"
        ),
        (
            "TEST_MIGRATION_DATABASE_URL",
            "postgres://soc_migrator_test:pw2@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_SETUP_DATABASE_URL",
            "postgres://soc_setup_test:pw3@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_JWT_SECRET",
            "test_only_high_entropy_key_0123456789abcdef"
        ),
    ]))
    .is_err());

    // Reject URL equality with DATABASE_URL
    assert!(load_isolated_test_env_from_lookup(map_lookup(&[
        (
            "DATABASE_URL",
            "postgres://soc_app_test:pw1@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_DATABASE_URL",
            "postgres://soc_app_test:pw1@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_MIGRATION_DATABASE_URL",
            "postgres://soc_migrator_test:pw2@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_SETUP_DATABASE_URL",
            "postgres://soc_setup_test:pw3@localhost:5432/soc_analytics_test"
        ),
        (
            "TEST_JWT_SECRET",
            "test_only_high_entropy_key_0123456789abcdef"
        ),
    ]))
    .is_err());

    // Schema identifier validator rejects non-ephemeral or dangerous names
    assert!(validate_ephemeral_schema_ident("public").is_err());
    assert!(validate_ephemeral_schema_ident("extensions").is_err());
    assert!(validate_ephemeral_schema_ident("soc_analytics").is_err());
    assert!(validate_ephemeral_schema_ident("test_soc_invalid_drop\"table").is_err());
    assert!(validate_ephemeral_schema_ident("test_soc_0123456789abcdef0123456789abcdef").is_ok());
}
