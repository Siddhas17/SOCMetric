use crate::config::settings::Environment;
use crate::database::DatabaseHealth;
use crate::AppState;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub environment: String,
    pub uptime_seconds: u64,
    pub timestamp: DateTime<Utc>,
    pub database: DatabaseHealthStatus,
}

#[derive(Serialize)]
pub struct DatabaseHealthStatus {
    pub connected: bool,
    pub details: Option<DatabaseHealth>,
    pub error: Option<String>,
}

pub async fn health_check(State(state): State<AppState>) -> impl IntoResponse {
    let uptime = state.start_time.elapsed().as_secs();

    let (connected, details, raw_error) = state.db.check_health().await;
    let overall_status = if connected { "healthy" } else { "degraded" };
    let error = if state.config.env_mode == Environment::Production && raw_error.is_some() {
        Some("Database connection degraded or unavailable".to_string())
    } else {
        raw_error
    };

    let response = HealthResponse {
        status: overall_status.to_string(),
        service: "SOC Performance Analytics API".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        environment: state.config.environment.clone(),
        uptime_seconds: uptime,
        timestamp: Utc::now(),
        database: DatabaseHealthStatus {
            connected,
            details,
            error,
        },
    };

    (StatusCode::OK, Json(response))
}
