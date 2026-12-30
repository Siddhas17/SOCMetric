mod common;

use common::{build_offline_test_app_config, with_test_sandbox};
use soc_backend::{config::Environment, create_app, database::DatabaseManager, AppState};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn test_offline_tcp_listener_and_health_probe() {
    let mut config = build_offline_test_app_config(
        "postgres://offline_user:offline_pass@127.0.0.1:59996/dummy".to_string(),
        "offline_tcp_test_secret_key_0123456789abcdef".to_string(),
    );
    config.database.timeout_seconds = 1;

    let db = DatabaseManager::new_with_env(config.database.clone(), Environment::Test).await;
    let state = AppState {
        db: db.clone(),
        config,
        start_time: Instant::now(),
    };
    let app = create_app(state);

    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("Skipping TCP bind in restricted sandbox environment: {}", e);
            db.shutdown().await;
            return;
        }
        Err(e) => panic!("Failed to bind ephemeral TCP port: {}", e),
    };
    let local_addr = listener.local_addr().expect("Local address");

    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut stream = match tokio::net::TcpStream::connect(local_addr).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "Skipping TCP connect in restricted sandbox environment: {}",
                e
            );
            server_handle.abort();
            db.shutdown().await;
            return;
        }
        Err(e) => panic!("Failed to establish TCP connection: {}", e),
    };

    let request = "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut response_bytes = Vec::new();
    stream.read_to_end(&mut response_bytes).await.unwrap();
    let response_str = String::from_utf8_lossy(&response_bytes);

    assert!(response_str.starts_with("HTTP/1.1 200 OK"));
    assert!(response_str.contains("SOC Performance Analytics API"));
    assert!(response_str.contains("\"connected\":false"));

    server_handle.abort();
    db.shutdown().await;
}

#[tokio::test]
async fn test_live_tcp_listener_and_health_probe_isolated() {
    with_test_sandbox(|sandbox| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind ephemeral TCP port");
        let local_addr = listener.local_addr().expect("Local address");

        let app = sandbox.app.clone();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut stream = tokio::net::TcpStream::connect(local_addr)
            .await
            .expect("Failed to connect to live test TCP listener");

        let request = "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut response_bytes = Vec::new();
        stream.read_to_end(&mut response_bytes).await.unwrap();
        let response_str = String::from_utf8_lossy(&response_bytes);

        assert!(response_str.starts_with("HTTP/1.1 200 OK"));
        assert!(response_str.contains("\"connected\":true"));
        assert!(response_str.contains("\"database_name\":\"soc_analytics_test\""));

        server_handle.abort();
    })
    .await;
}
