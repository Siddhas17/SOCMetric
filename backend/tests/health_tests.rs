mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::build_offline_test_app_config;
use soc_backend::{config::Environment, create_app, database::DatabaseManager, AppState};
use std::time::Instant;
use tower::ServiceExt;

#[tokio::test]
async fn test_health_check_endpoint() {
    let mut config = build_offline_test_app_config(
        "postgres://offline_user:offline_pass@127.0.0.1:59999/dummy".to_string(),
        "offline_test_jwt_secret_key_0123456789abcdef".to_string(),
    );
    config.database.timeout_seconds = 1;

    let db = DatabaseManager::new_with_env(config.database.clone(), Environment::Test).await;
    let state = AppState {
        db: db.clone(),
        config,
        start_time: Instant::now(),
    };

    let app = create_app(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("Failed to execute request");

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("Failed to read response body");

    let json_val: serde_json::Value = serde_json::from_slice(&body).expect("Valid JSON");
    assert_eq!(json_val["service"], "SOC Performance Analytics API");
    assert_eq!(json_val["status"], "degraded");
    assert_eq!(json_val["database"]["connected"], false);
    assert!(json_val["database"]["error"].is_string());

    db.shutdown().await;
}

#[tokio::test]
async fn test_production_health_masks_internal_database_error_details() {
    let mut config = build_offline_test_app_config(
        "postgres://offline_user:offline_pass@127.0.0.1:59998/dummy".to_string(),
        "offline_prod_jwt_secret_key_0123456789abcdef".to_string(),
    );
    config.env_mode = Environment::Production;
    config.environment = "production".to_string();
    config.database.timeout_seconds = 1;

    let db = DatabaseManager::new_with_env(config.database.clone(), Environment::Production).await;
    let state = AppState {
        db: db.clone(),
        config,
        start_time: Instant::now(),
    };
    let app = create_app(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("Failed to execute request");

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json_val["database"]["error"],
        "Database connection degraded or unavailable"
    );

    db.shutdown().await;
}
