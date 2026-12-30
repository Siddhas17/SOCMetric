use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{
    AddIncidentNoteRequest, AssignIncidentRequest, AssociateAlertsRequest, CloseIncidentRequest,
    CreateIncidentRequest, IncidentFilterQuery, ResolveIncidentRequest,
    UpdateIncidentStatusRequest,
};
use crate::services::IncidentService;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde_json::json;
use uuid::Uuid;

pub async fn create_incident(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<CreateIncidentRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let incident = IncidentService::create_incident(&pool, &auth, &payload).await?;
    Ok((StatusCode::CREATED, Json(incident)))
}

pub async fn list_incidents(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Query(filter): Query<IncidentFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let paginated = IncidentService::list_incidents(&pool, &auth, &filter).await?;
    Ok((StatusCode::OK, Json(paginated)))
}

pub async fn get_incident(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let detail = IncidentService::get_incident(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(detail)))
}

pub async fn update_incident_status(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateIncidentStatusRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = IncidentService::update_status(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn assign_incident(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AssignIncidentRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = IncidentService::assign(&pool, &auth, id, payload.analyst_id).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn associate_alerts(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AssociateAlertsRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let count = IncidentService::associate_alerts(&pool, &auth, id, &payload).await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "success": true, "associated_count": count })),
    ))
}

pub async fn remove_alert_association(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path((id, alert_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    IncidentService::remove_alert_association(&pool, &auth, id, alert_id).await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "success": true, "message": "Alert association removed" })),
    ))
}

pub async fn add_incident_note(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AddIncidentNoteRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let note = IncidentService::add_note(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::CREATED, Json(note)))
}

pub async fn get_incident_history(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let history = IncidentService::get_history(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(history)))
}

pub async fn resolve_incident(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<ResolveIncidentRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = IncidentService::resolve(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn close_incident(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CloseIncidentRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = IncidentService::close(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::OK, Json(updated)))
}
