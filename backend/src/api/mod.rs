pub mod alerts;
pub mod auth;
pub mod health;
pub mod incidents;

use crate::AppState;
use axum::{
    routing::{delete, get, patch, post, put},
    Router,
};

pub fn create_api_router() -> Router<AppState> {
    Router::new()
        // Health probe
        .route("/health", get(health::health_check))
        // Read-only First-Time Setup Status Probe (CLI-only onboarding)
        .route("/auth/setup-status", get(auth::setup_status))
        // Authentication & Session
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/change-password", post(auth::change_password))
        .route("/auth/me", get(auth::me))
        .route("/auth/register", post(auth::register))
        // User & Role Management
        .route("/users", get(auth::list_users))
        .route("/users/:id/status", patch(auth::update_user_status))
        .route(
            "/users/:id/roles",
            put(auth::update_user_roles).patch(auth::update_user_roles),
        )
        // Alerts Endpoints
        .route(
            "/alerts",
            post(alerts::create_alert).get(alerts::list_alerts),
        )
        .route("/alerts/:id", get(alerts::get_alert))
        .route("/alerts/:id/incidents", get(alerts::get_alert_incidents))
        .route("/alerts/:id/status", patch(alerts::update_alert_status))
        .route("/alerts/:id/assign", patch(alerts::assign_alert))
        .route("/alerts/:id/acknowledge", post(alerts::acknowledge_alert))
        .route("/alerts/:id/resolve", post(alerts::resolve_alert))
        .route("/alerts/:id/close", post(alerts::close_alert))
        // Incidents Endpoints
        .route(
            "/incidents",
            post(incidents::create_incident).get(incidents::list_incidents),
        )
        .route("/incidents/:id", get(incidents::get_incident))
        .route(
            "/incidents/:id/status",
            patch(incidents::update_incident_status),
        )
        .route("/incidents/:id/assign", patch(incidents::assign_incident))
        .route("/incidents/:id/alerts", post(incidents::associate_alerts))
        .route(
            "/incidents/:id/alerts/:alert_id",
            delete(incidents::remove_alert_association),
        )
        .route("/incidents/:id/notes", post(incidents::add_incident_note))
        .route(
            "/incidents/:id/history",
            get(incidents::get_incident_history),
        )
        .route("/incidents/:id/resolve", post(incidents::resolve_incident))
        .route("/incidents/:id/close", post(incidents::close_incident))
}
