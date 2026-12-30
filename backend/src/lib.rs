pub mod api;
pub mod config;
pub mod database;
pub mod errors;
pub mod middleware;
pub mod models;
pub mod repositories;
pub mod services;
pub mod utils;

use axum::http::Request;
use axum::Router;
use config::AppConfig;
use database::DatabaseManager;
use middleware::build_cors_layer;
use std::sync::Arc;
use std::time::Instant;
use tower_http::trace::{DefaultOnRequest, DefaultOnResponse, TraceLayer};
use tracing::Level;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<DatabaseManager>,
    pub config: AppConfig,
    pub start_time: Instant,
}

pub fn create_app(state: AppState) -> Router {
    let cors_layer = build_cors_layer(&state.config.cors, state.config.env_mode);
    let api_router = api::create_api_router();

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(|request: &Request<_>| {
            tracing::info_span!(
                "http_request",
                method = %request.method(),
                uri = %request.uri().path(),
            )
        })
        .on_request(DefaultOnRequest::new().level(Level::DEBUG))
        .on_response(DefaultOnResponse::new().level(Level::INFO));

    Router::new()
        .nest("/api/v1", api_router)
        .layer(cors_layer)
        .layer(trace_layer)
        .with_state(state)
}
