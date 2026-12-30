use soc_backend::{config::AppConfig, create_app, database::DatabaseManager, AppState};
use std::sync::Arc;
use std::time::Instant;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let start_time = Instant::now();

    // 1. Load application configuration
    let config = match AppConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Configuration initialization failed: {}", err);
            std::process::exit(1);
        }
    };

    // 2. Initialize structured logging
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.log_level)),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    tracing::info!(
        "Initializing SOC Analytics Platform Backend v{}",
        env!("CARGO_PKG_VERSION")
    );
    tracing::info!("Environment: {}", config.environment);
    tracing::info!("Configured CORS origins: {:?}", config.cors.allowed_origins);

    // 3. Check for explicit migration execution flag
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--migrate") {
        tracing::info!(
            "Explicit --migrate flag provided. Running database migrations as soc_migrator..."
        );
        let migration_url = config.database.migration_url.as_ref().ok_or(
            "MIGRATION_DATABASE_URL is required when running --migrate; refusing fallback to DATABASE_URL.",
        )?;
        let mut mig_cfg = config.database.clone();
        mig_cfg.url = migration_url.clone();
        mig_cfg.max_connections = 2;
        mig_cfg.min_connections = 1;
        let mig_pool = soc_backend::database::pool::create_pool(&mig_cfg).await?;
        soc_backend::database::pool::run_migrations(&mig_pool).await?;
        mig_pool.close().await;
        tracing::info!("All schema migrations applied successfully.");
    }

    // 4. Initialize Resilient Database Manager (connects strictly as runtime app role)
    let db = DatabaseManager::new_with_env(config.database.clone(), config.env_mode).await;
    let db_shutdown = Arc::clone(&db);

    // 5. Build application state and router
    let state = AppState {
        db,
        config: config.clone(),
        start_time,
    };

    let app = create_app(state);

    // 6. Bind TCP listener
    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Server listening on http://{}", addr);
    tracing::info!("Health check available at http://{}/api/v1/health", addr);

    // 7. Run server with graceful shutdown
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    db_shutdown.shutdown().await;
    tracing::info!("SOC Analytics Platform Backend gracefully terminated.");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C signal handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Received Ctrl+C shutdown signal. Draining connections...");
        },
        _ = terminate => {
            tracing::info!("Received SIGTERM shutdown signal. Draining connections...");
        },
    }
}
