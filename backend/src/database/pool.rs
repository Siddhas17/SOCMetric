use crate::config::settings::{DatabaseConfig, Environment};
use crate::errors::AppError;
use serde::Serialize;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseHealth {
    pub status: String,
    pub database_name: Option<String>,
    pub latency_ms: u64,
    pub open_connections: u32,
    pub idle_connections: u32,
}

/// Masks credentials inside a database connection URL using proper RFC-3986 URL parsing.
/// Never echoes raw malformed connection strings or embedded credentials on parse errors.
pub fn sanitize_db_url(raw_url: &str) -> String {
    match Url::parse(raw_url) {
        Ok(mut parsed) => {
            if parsed.password().is_some() && parsed.set_password(Some("****")).is_err() {
                return "[DATABASE_URL_REDACTED]".to_string();
            }
            parsed.to_string()
        }
        Err(_) => "[INVALID_DATABASE_URL_REDACTED]".to_string(),
    }
}

pub async fn create_pool(config: &DatabaseConfig) -> Result<PgPool, AppError> {
    create_pool_with_search_path(config, None).await
}

pub async fn create_pool_with_search_path(
    config: &DatabaseConfig,
    search_path: Option<&str>,
) -> Result<PgPool, AppError> {
    tracing::info!(
        "Configuring PostgreSQL connection pool (max: {}, min: {}, timeout: {}s, url: {})",
        config.max_connections,
        config.min_connections,
        config.timeout_seconds,
        sanitize_db_url(&config.url)
    );

    let mut opts = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(Duration::from_secs(config.timeout_seconds))
        .idle_timeout(Duration::from_secs(600));

    if let Some(sp) = search_path {
        let sp_owned = sp.to_string();
        opts = opts.after_connect(move |conn, _meta| {
            let sp_inner = sp_owned.clone();
            Box::pin(async move {
                sqlx::query("SELECT pg_catalog.set_config('search_path', $1, false)")
                    .bind(&sp_inner)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        });
    }

    let pool = opts
        .connect(&config.url)
        .await
        .map_err(AppError::Database)?;

    tracing::info!("Successfully established PostgreSQL connection pool");
    Ok(pool)
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), AppError> {
    tracing::info!("Executing database migrations from ./migrations");
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(AppError::Migration)?;
    tracing::info!("Database migrations executed successfully");
    Ok(())
}

pub async fn check_database_health(pool: &PgPool, env_mode: Environment) -> DatabaseHealth {
    let start = Instant::now();
    let probe_future = sqlx::query("SELECT current_database()").fetch_one(pool);
    let probe_result = tokio::time::timeout(Duration::from_millis(2000), probe_future).await;

    let latency = start.elapsed().as_millis() as u64;

    match probe_result {
        Ok(Ok(row)) => {
            let db_name: String = row.try_get(0).unwrap_or_else(|_| "unknown".to_string());
            DatabaseHealth {
                status: "healthy".to_string(),
                database_name: Some(db_name),
                latency_ms: latency,
                open_connections: pool.size(),
                idle_connections: pool.num_idle() as u32,
            }
        }
        Ok(Err(err)) => {
            tracing::warn!("Database health probe failed: {:?}", err);
            let status = if env_mode == Environment::Production {
                "degraded: database health probe failed".to_string()
            } else {
                format!("degraded: {}", err)
            };
            DatabaseHealth {
                status,
                database_name: None,
                latency_ms: latency,
                open_connections: pool.size(),
                idle_connections: pool.num_idle() as u32,
            }
        }
        Err(_) => {
            tracing::warn!("Database health probe timed out after 2000ms");
            DatabaseHealth {
                status: "degraded: probe timed out (server unreachable)".to_string(),
                database_name: None,
                latency_ms: latency,
                open_connections: pool.size(),
                idle_connections: pool.num_idle() as u32,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_db_url;

    #[test]
    fn test_sanitize_db_url_masks_complex_passwords() {
        let masked =
            sanitize_db_url("postgres://soc_app:p%40ss%3Aword@127.0.0.1:5432/soc_analytics");
        assert!(masked.contains("soc_app:****@127.0.0.1:5432/soc_analytics"));
        assert!(!masked.contains("p%40ss"));

        let no_pass = sanitize_db_url("postgres://soc_app@localhost:5432/soc_analytics");
        assert_eq!(no_pass, "postgres://soc_app@localhost:5432/soc_analytics");
    }

    #[test]
    fn test_sanitize_db_url_redacts_malformed_input() {
        let masked = sanitize_db_url("not-a-valid-url-with-secret-token");
        assert_eq!(masked, "[INVALID_DATABASE_URL_REDACTED]");
    }
}
