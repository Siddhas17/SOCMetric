use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{
    AlertFilterQuery, AssignAlertRequest, CreateAlertRequest, UpdateAlertStatusRequest,
};
use crate::services::AlertService;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use uuid::Uuid;

pub async fn create_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<CreateAlertRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let alert = AlertService::create_alert(&pool, &auth, &payload).await?;
    Ok((StatusCode::CREATED, Json(alert)))
}

pub async fn list_alerts(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Query(filter): Query<AlertFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let paginated = AlertService::list_alerts(&pool, &auth, &filter).await?;
    Ok((StatusCode::OK, Json(paginated)))
}

pub async fn get_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let alert = AlertService::get_alert(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(alert)))
}

pub async fn get_alert_incidents(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let incidents = AlertService::get_alert_incidents(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(incidents)))
}

pub async fn update_alert_status(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateAlertStatusRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = AlertService::update_status(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn assign_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<AssignAlertRequest>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = AlertService::assign(&pool, &auth, id, &payload).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn acknowledge_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = AlertService::acknowledge(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn resolve_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = AlertService::resolve(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(updated)))
}

pub async fn close_alert(
    auth: AuthenticatedUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let pool = state.db.get_pool().await.ok_or_else(|| {
        AppError::Internal("Database connection is currently unavailable".to_string())
    })?;

    let updated = AlertService::close(&pool, &auth, id).await?;
    Ok((StatusCode::OK, Json(updated)))
}
