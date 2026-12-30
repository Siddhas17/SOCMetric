use soc_backend::config::AppConfig;
use soc_backend::database::pool::{create_pool, run_migrations};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = match AppConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Configuration load failed: {}", err);
            std::process::exit(1);
        }
    };

    let migration_url = match config.database.migration_url.as_ref() {
        Some(url) => url.clone(),
        None => {
            eprintln!(
                "ERROR: MIGRATION_DATABASE_URL is required; refusing fallback to DATABASE_URL."
            );
            std::process::exit(1);
        }
    };

    let mut mig_cfg = config.database.clone();
    mig_cfg.url = migration_url;
    mig_cfg.max_connections = 2;
    mig_cfg.min_connections = 1;

    println!("Connecting to PostgreSQL as migration owner role...");
    let pool = match create_pool(&mig_cfg).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to connect with migration credentials: {}", e);
            std::process::exit(1);
        }
    };

    println!("Applying pending SQLx database schema migrations...");
    match run_migrations(&pool).await {
        Ok(_) => {
            pool.close().await;
            println!("SUCCESS: All SQLx database migrations applied successfully.");
            Ok(())
        }
        Err(e) => {
            pool.close().await;
            eprintln!("ERROR applying migrations: {}", e);
            std::process::exit(1);
        }
    }
}
