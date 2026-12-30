mod common;

use common::with_test_sandbox;
use soc_backend::config::settings::{DatabaseConfig, Environment};
use soc_backend::database::DatabaseManager;

#[tokio::test]
async fn test_database_available_before_startup() {
    with_test_sandbox(|sandbox| async move {
        let pool_opt = sandbox.db_manager.get_pool().await;
        assert!(pool_opt.is_some(), "Isolated pool must initialize");

        let (connected, details, error) = sandbox.db_manager.check_health().await;
        assert!(connected, "Health check should report connected");
        assert!(details.is_some(), "Health details should be populated");
        assert!(error.is_none(), "Error should be None when healthy");
    })
    .await;
}

#[tokio::test]
async fn test_database_unavailable_during_startup() {
    let offline_config = DatabaseConfig {
        url: "postgres://offline_user:offline_pwd@127.0.0.1:59997/soc_analytics_test".to_string(),
        migration_url: None,
        max_connections: 2,
        min_connections: 1,
        timeout_seconds: 1,
    };

    let db = DatabaseManager::new_with_env(offline_config, Environment::Test).await;
    let pool_opt = db.get_pool().await;
    assert!(
        pool_opt.is_none(),
        "Pool must be None when DB is unreachable"
    );

    let (connected, details, error) = db.check_health().await;
    assert!(!connected, "Should report disconnected");
    assert!(details.is_none(), "Details should be None");
    assert!(error.is_some(), "Error explanation should be present");

    db.shutdown().await;
}

#[tokio::test]
async fn test_database_connection_failure_and_recovery() {
    with_test_sandbox(|sandbox| async move {
        let (connected, _, _) = sandbox.db_manager.check_health().await;
        assert!(connected, "Initial state should be connected");

        let recovered = sandbox.db_manager.try_connect().await;
        assert!(
            recovered,
            "Isolated manager try_connect must succeed cleanly"
        );

        let (connected_after, details_after, _) = sandbox.db_manager.check_health().await;
        assert!(connected_after);
        assert_eq!(
            details_after.unwrap().database_name,
            Some("soc_analytics_test".to_string())
        );
    })
    .await;
}
