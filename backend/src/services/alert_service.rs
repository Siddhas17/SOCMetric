use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{
    Alert, AlertFilterQuery, AlertSeverity, AlertStatus, AssignAlertRequest, CreateAlertRequest,
    PaginatedResponse, UpdateAlertStatusRequest,
};
use crate::repositories::{AlertRepository, UserRepository};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

pub struct AlertService;

impl AlertService {
    pub fn validate_alert_transition(
        current_str: &str,
        target_str: &str,
    ) -> Result<AlertStatus, AppError> {
        let current = AlertStatus::from_str(current_str).map_err(|_| {
            AppError::BadRequest(format!("Current status '{}' is invalid", current_str))
        })?;
        let target = AlertStatus::from_str(target_str).map_err(AppError::BadRequest)?;

        if current == target {
            return Err(AppError::Conflict(format!(
                "Alert is already in status '{}'",
                current
            )));
        }

        let is_valid = match current {
            AlertStatus::New => matches!(
                target,
                AlertStatus::Acknowledged | AlertStatus::InProgress | AlertStatus::Closed
            ),
            AlertStatus::Acknowledged => matches!(
                target,
                AlertStatus::InProgress | AlertStatus::Resolved | AlertStatus::Closed
            ),
            AlertStatus::InProgress => {
                matches!(target, AlertStatus::Resolved | AlertStatus::Closed)
            }
            AlertStatus::Resolved => {
                matches!(target, AlertStatus::Closed | AlertStatus::InProgress)
            }
            AlertStatus::Closed => false, // Closed is terminal
        };

        if !is_valid {
            return Err(AppError::Conflict(format!(
                "Invalid alert status transition from '{}' to '{}'",
                current, target
            )));
        }

        Ok(target)
    }

    fn check_analyst_alert_ownership(
        user: &AuthenticatedUser,
        alert: &Alert,
    ) -> Result<(), AppError> {
        if user.has_role("SOC_MANAGER") || user.has_role("ADMIN") {
            return Ok(());
        }
        if let Some(assigned) = alert.assigned_analyst_id {
            if assigned != user.id {
                return Err(AppError::Forbidden(
                    "Access denied: Alert is assigned to another analyst".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub async fn create_alert(
        pool: &PgPool,
        user: &AuthenticatedUser,
        req: &CreateAlertRequest,
    ) -> Result<Alert, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers do not have permission to create alerts".to_string(),
            ));
        }

        let title = req.title.trim();
        if title.is_empty() {
            return Err(AppError::BadRequest(
                "Alert title cannot be empty".to_string(),
            ));
        }
        if title.len() > 255 {
            return Err(AppError::BadRequest(
                "Alert title must not exceed 255 characters".to_string(),
            ));
        }

        let source = req.source.trim();
        if source.is_empty() {
            return Err(AppError::BadRequest(
                "Alert source cannot be empty".to_string(),
            ));
        }
        if source.len() > 100 {
            return Err(AppError::BadRequest(
                "Alert source must not exceed 100 characters".to_string(),
            ));
        }

        if let Some(desc) = &req.description {
            if desc.len() > 5000 {
                return Err(AppError::BadRequest(
                    "Alert description must not exceed 5000 characters".to_string(),
                ));
            }
        }

        if let Some(score) = req.confidence_score {
            if !(0.0..=1.0).contains(&score) {
                return Err(AppError::BadRequest(
                    "confidence_score must be between 0.0 and 1.0".to_string(),
                ));
            }
        }

        if let Some(meta) = &req.metadata {
            let s = serde_json::to_string(meta).unwrap_or_default();
            if s.len() > 65536 {
                return Err(AppError::BadRequest(
                    "Metadata payload exceeds 65536 bytes limit".to_string(),
                ));
            }
        }

        if let Some(sev) = &req.severity {
            AlertSeverity::from_str(sev).map_err(AppError::BadRequest)?;
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let alert = AlertRepository::create_tx(&mut tx, req, Some(user.id)).await?;

        // Audit log within the same transaction
        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "ALERT_CREATED",
            "ALERT",
            Some(&alert.id.to_string()),
            None,
            serde_json::json!({
                "identifier": alert.alert_identifier,
                "title": alert.title,
                "severity": alert.severity,
                "source": alert.source,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(alert)
    }

    pub async fn list_alerts(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        filter: &AlertFilterQuery,
    ) -> Result<PaginatedResponse<Alert>, AppError> {
        if let (Some(start), Some(end)) = (filter.start_date, filter.end_date) {
            if start > end {
                return Err(AppError::BadRequest(
                    "start_date cannot be after end_date".to_string(),
                ));
            }
        }

        AlertRepository::list(pool, filter).await
    }

    pub async fn get_alert(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<Alert, AppError> {
        AlertRepository::find_by_id(pool, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Alert with ID '{}' not found", id)))
    }

    pub async fn get_alert_incidents(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<Vec<crate::models::Incident>, AppError> {
        let alert = AlertRepository::find_by_id(pool, id).await?;
        if alert.is_none() {
            return Err(AppError::NotFound(format!(
                "Alert with ID '{}' not found",
                id
            )));
        }
        AlertRepository::find_associated_incidents(pool, id).await
    }

    pub async fn update_status(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &UpdateAlertStatusRequest,
    ) -> Result<Alert, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot modify alert status".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let alert = AlertRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Alert with ID '{}' not found", id)))?;

        // Strict analyst ownership check
        Self::check_analyst_alert_ownership(user, &alert)?;

        let next_status = Self::validate_alert_transition(&alert.status, &req.status)?;

        // Closure reason requirement
        if next_status == AlertStatus::Closed {
            let reason = req.reason.as_deref().unwrap_or("").trim();
            if reason.is_empty() {
                return Err(AppError::BadRequest(
                    "Closure reason is required to close an alert".to_string(),
                ));
            }
        }

        if let Some(reason) = &req.reason {
            if reason.len() > 10000 {
                return Err(AppError::BadRequest(
                    "Reason cannot exceed 10000 characters".to_string(),
                ));
            }
        }

        let updated = AlertRepository::update_status_tx(&mut tx, id, &next_status.to_string())
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Alert with ID '{}' not found", id)))?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "ALERT_STATUS_CHANGED",
            "ALERT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "previous_status": alert.status,
                "new_status": next_status.to_string(),
                "reason": req.reason,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(updated)
    }

    pub async fn assign(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &AssignAlertRequest,
    ) -> Result<Alert, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot assign analysts".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let alert = AlertRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Alert with ID '{}' not found", id)))?;

        // If user is SECURITY_ANALYST and not manager/admin
        if !user.has_role("SOC_MANAGER") && !user.has_role("ADMIN") {
            // Cannot modify another analyst's assigned alert
            if let Some(curr_assigned) = alert.assigned_analyst_id {
                if curr_assigned != user.id {
                    return Err(AppError::Forbidden(
                        "Access denied: Alert is assigned to another analyst".to_string(),
                    ));
                }
            }
            // Can only assign to themselves
            if let Some(target_id) = req.analyst_id {
                if target_id != user.id {
                    return Err(AppError::Forbidden(
                        "Security analysts can only assign alerts to themselves".to_string(),
                    ));
                }
            }
        }

        // If analyst_id is specified, verify user exists
        if let Some(target_id) = req.analyst_id {
            let target_user = UserRepository::find_by_id(pool, target_id).await?;
            if target_user.is_none() {
                return Err(AppError::BadRequest(format!(
                    "Assigned user with ID '{}' does not exist",
                    target_id
                )));
            }
        }

        let updated = AlertRepository::update_assignment_tx(&mut tx, id, req.analyst_id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Alert with ID '{}' not found", id)))?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "ALERT_ASSIGNMENT_UPDATED",
            "ALERT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "previous_analyst": alert.assigned_analyst_id,
                "new_analyst": req.analyst_id,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(updated)
    }

    pub async fn acknowledge(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<Alert, AppError> {
        Self::update_status(
            pool,
            user,
            id,
            &UpdateAlertStatusRequest {
                status: "ACKNOWLEDGED".to_string(),
                reason: Some("Alert acknowledged by analyst".to_string()),
            },
        )
        .await
    }

    pub async fn resolve(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<Alert, AppError> {
        Self::update_status(
            pool,
            user,
            id,
            &UpdateAlertStatusRequest {
                status: "RESOLVED".to_string(),
                reason: Some("Alert resolved".to_string()),
            },
        )
        .await
    }

    pub async fn close(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<Alert, AppError> {
        Self::update_status(
            pool,
            user,
            id,
            &UpdateAlertStatusRequest {
                status: "CLOSED".to_string(),
                reason: Some("Alert closed".to_string()),
            },
        )
        .await
    }
}
