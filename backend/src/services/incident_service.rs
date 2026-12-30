use crate::errors::AppError;
use crate::middleware::auth::AuthenticatedUser;
use crate::models::{
    AddIncidentNoteRequest, AssociateAlertsRequest, CloseIncidentRequest, CreateIncidentRequest,
    Incident, IncidentDetailResponse, IncidentFilterQuery, IncidentHistoryResponse, IncidentNote,
    IncidentPriority, IncidentSeverity, IncidentStatus, PaginatedResponse, ResolveIncidentRequest,
    UpdateIncidentStatusRequest,
};
use crate::repositories::{IncidentRepository, UserRepository};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

pub struct IncidentService;

impl IncidentService {
    pub fn validate_incident_transition(
        current_str: &str,
        target_str: &str,
    ) -> Result<IncidentStatus, AppError> {
        let current = IncidentStatus::from_str(current_str).map_err(|_| {
            AppError::BadRequest(format!("Current status '{}' is invalid", current_str))
        })?;
        let target = IncidentStatus::from_str(target_str).map_err(AppError::BadRequest)?;

        if current == target {
            return Err(AppError::Conflict(format!(
                "Incident is already in status '{}'",
                current
            )));
        }

        let is_valid = match current {
            IncidentStatus::Open => {
                matches!(
                    target,
                    IncidentStatus::Investigating | IncidentStatus::Closed
                )
            }
            IncidentStatus::Investigating => matches!(
                target,
                IncidentStatus::Contained | IncidentStatus::Resolved | IncidentStatus::Closed
            ),
            IncidentStatus::Contained => {
                matches!(target, IncidentStatus::Resolved | IncidentStatus::Closed)
            }
            IncidentStatus::Resolved => {
                matches!(
                    target,
                    IncidentStatus::Closed | IncidentStatus::Investigating
                )
            }
            IncidentStatus::Closed => false, // Terminal
        };

        if !is_valid {
            return Err(AppError::Conflict(format!(
                "Invalid incident status transition from '{}' to '{}'",
                current, target
            )));
        }

        Ok(target)
    }

    fn check_analyst_incident_ownership(
        user: &AuthenticatedUser,
        incident: &Incident,
    ) -> Result<(), AppError> {
        if user.has_role("SOC_MANAGER") || user.has_role("ADMIN") {
            return Ok(());
        }
        if let Some(assigned) = incident.assigned_analyst_id {
            if assigned != user.id {
                return Err(AppError::Forbidden(
                    "Access denied: Incident is assigned to another analyst".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub async fn create_incident(
        pool: &PgPool,
        user: &AuthenticatedUser,
        req: &CreateIncidentRequest,
    ) -> Result<Incident, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers do not have permission to create incidents".to_string(),
            ));
        }

        let title = req.title.trim();
        if title.is_empty() {
            return Err(AppError::BadRequest(
                "Incident title cannot be empty".to_string(),
            ));
        }
        if title.len() > 255 {
            return Err(AppError::BadRequest(
                "Incident title must not exceed 255 characters".to_string(),
            ));
        }

        if let Some(desc) = &req.description {
            if desc.len() > 5000 {
                return Err(AppError::BadRequest(
                    "Incident description must not exceed 5000 characters".to_string(),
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
            IncidentSeverity::from_str(sev).map_err(AppError::BadRequest)?;
        }
        if let Some(prio) = &req.priority {
            IncidentPriority::from_str(prio).map_err(AppError::BadRequest)?;
        }

        if let Some(analyst_id) = req.assigned_analyst_id {
            let analyst = UserRepository::find_by_id(pool, analyst_id).await?;
            if analyst.is_none() {
                return Err(AppError::BadRequest(format!(
                    "Assigned analyst '{}' does not exist",
                    analyst_id
                )));
            }
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let incident = IncidentRepository::create_tx(&mut tx, req, Some(user.id)).await?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_CREATED",
            "INCIDENT",
            Some(&incident.id.to_string()),
            None,
            serde_json::json!({
                "identifier": incident.incident_identifier,
                "title": incident.title,
                "severity": incident.severity,
                "priority": incident.priority,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(incident)
    }

    pub async fn list_incidents(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        filter: &IncidentFilterQuery,
    ) -> Result<PaginatedResponse<Incident>, AppError> {
        if let (Some(start), Some(end)) = (filter.start_date, filter.end_date) {
            if start > end {
                return Err(AppError::BadRequest(
                    "start_date cannot be after end_date".to_string(),
                ));
            }
        }

        IncidentRepository::list(pool, filter).await
    }

    pub async fn get_incident(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<IncidentDetailResponse, AppError> {
        IncidentRepository::find_detail_by_id(pool, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))
    }

    pub async fn update_status(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &UpdateIncidentStatusRequest,
    ) -> Result<Incident, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot update incident status".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        // Strict analyst ownership check
        Self::check_analyst_incident_ownership(user, &current)?;

        let next_status = Self::validate_incident_transition(&current.status, &req.status)?;

        // Direct PATCH status bypass prevention
        let mut resolution_summary: Option<&str> = None;
        if next_status == IncidentStatus::Resolved {
            let summary = req.notes.as_deref().unwrap_or("").trim();
            if summary.is_empty() {
                return Err(AppError::BadRequest(
                    "Resolution summary is required when transitioning to RESOLVED".to_string(),
                ));
            }
            resolution_summary = Some(summary);
        }

        if next_status == IncidentStatus::Closed {
            if !user.has_role("SOC_MANAGER") && !user.has_role("ADMIN") {
                return Err(AppError::Forbidden(
                    "Closing incidents requires SOC_MANAGER or ADMIN privileges".to_string(),
                ));
            }
            let notes = req.notes.as_deref().unwrap_or("").trim();
            if notes.is_empty() {
                return Err(AppError::BadRequest(
                    "Closure notes are required when transitioning to CLOSED".to_string(),
                ));
            }
        }

        if let Some(notes) = &req.notes {
            if notes.len() > 10000 {
                return Err(AppError::BadRequest(
                    "Notes cannot exceed 10000 characters".to_string(),
                ));
            }
        }

        let updated = IncidentRepository::update_status_tx(
            &mut tx,
            id,
            &next_status.to_string(),
            &current.status,
            Some(user.id),
            req.notes.as_deref(),
            resolution_summary,
        )
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_STATUS_CHANGED",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "previous_status": current.status,
                "new_status": next_status.to_string(),
                "notes": req.notes,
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
        analyst_id: Option<Uuid>,
    ) -> Result<Incident, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot assign analysts to incidents".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        // Analysts may only assign incidents to themselves
        if !user.has_role("SOC_MANAGER") && !user.has_role("ADMIN") {
            // Cannot modify another analyst's assigned incident
            if let Some(curr_assigned) = current.assigned_analyst_id {
                if curr_assigned != user.id {
                    return Err(AppError::Forbidden(
                        "Access denied: Incident is assigned to another analyst".to_string(),
                    ));
                }
            }
            if let Some(target_id) = analyst_id {
                if target_id != user.id {
                    return Err(AppError::Forbidden(
                        "Security analysts can only assign incidents to themselves".to_string(),
                    ));
                }
            }
        }

        if let Some(target_id) = analyst_id {
            let target_user = UserRepository::find_by_id(pool, target_id).await?;
            if target_user.is_none() {
                return Err(AppError::BadRequest(format!(
                    "Assigned user with ID '{}' does not exist",
                    target_id
                )));
            }
        }

        let updated =
            IncidentRepository::update_assignment_tx(&mut tx, id, analyst_id, Some(user.id))
                .await?
                .ok_or_else(|| {
                    AppError::NotFound(format!("Incident with ID '{}' not found", id))
                })?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_ASSIGNMENT_UPDATED",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "new_analyst": analyst_id,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(updated)
    }

    pub async fn associate_alerts(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &AssociateAlertsRequest,
    ) -> Result<usize, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot associate alerts with incidents".to_string(),
            ));
        }

        if req.alert_ids.is_empty() {
            return Err(AppError::BadRequest(
                "alert_ids cannot be empty".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        Self::check_analyst_incident_ownership(user, &current)?;

        let count =
            IncidentRepository::associate_alerts_tx(&mut tx, id, &req.alert_ids, Some(user.id))
                .await?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "ALERTS_ASSOCIATED_WITH_INCIDENT",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "associated_count": count,
                "alert_ids": req.alert_ids,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(count)
    }

    pub async fn remove_alert_association(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        alert_id: Uuid,
    ) -> Result<bool, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot remove alert associations".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        Self::check_analyst_incident_ownership(user, &current)?;

        let removed =
            IncidentRepository::remove_alert_association_tx(&mut tx, id, alert_id, Some(user.id))
                .await?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "ALERT_DISSOCIATED_FROM_INCIDENT",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "alert_id": alert_id,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(removed)
    }

    pub async fn add_note(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &AddIncidentNoteRequest,
    ) -> Result<IncidentNote, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot add investigation notes".to_string(),
            ));
        }

        let content = req.content.trim();
        if content.is_empty() {
            return Err(AppError::BadRequest(
                "Note content cannot be empty".to_string(),
            ));
        }
        if content.len() > 10000 {
            return Err(AppError::BadRequest(
                "Note content must not exceed 10000 characters".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        Self::check_analyst_incident_ownership(user, &current)?;

        let note_type = req.note_type.as_deref().unwrap_or("INVESTIGATION");
        let note =
            IncidentRepository::add_note_tx(&mut tx, id, Some(user.id), note_type, content).await?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_NOTE_ADDED",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "note_id": note.id,
                "note_type": note.note_type,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(note)
    }

    pub async fn get_history(
        pool: &PgPool,
        _user: &AuthenticatedUser,
        id: Uuid,
    ) -> Result<IncidentHistoryResponse, AppError> {
        let exists = IncidentRepository::find_by_id(pool, id).await?;
        if exists.is_none() {
            return Err(AppError::NotFound(format!(
                "Incident with ID '{}' not found",
                id
            )));
        }

        IncidentRepository::get_history(pool, id).await
    }

    pub async fn resolve(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &ResolveIncidentRequest,
    ) -> Result<Incident, AppError> {
        if user.has_role("VIEWER") && !user.has_role("SECURITY_ANALYST") {
            return Err(AppError::Forbidden(
                "Viewers cannot resolve incidents".to_string(),
            ));
        }

        let summary = req.resolution_summary.trim();
        if summary.is_empty() {
            return Err(AppError::BadRequest(
                "Resolution summary is required to resolve an incident".to_string(),
            ));
        }
        if summary.len() > 10000 {
            return Err(AppError::BadRequest(
                "Resolution summary must not exceed 10000 characters".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        Self::check_analyst_incident_ownership(user, &current)?;
        Self::validate_incident_transition(&current.status, "RESOLVED")?;

        let updated = IncidentRepository::resolve_tx(
            &mut tx,
            id,
            Some(user.id),
            summary,
            req.root_cause.as_deref(),
        )
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_RESOLVED",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "resolution_summary": summary,
                "root_cause": req.root_cause,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(updated)
    }

    pub async fn close(
        pool: &PgPool,
        user: &AuthenticatedUser,
        id: Uuid,
        req: &CloseIncidentRequest,
    ) -> Result<Incident, AppError> {
        if !user.has_role("SOC_MANAGER") && !user.has_role("ADMIN") {
            return Err(AppError::Forbidden(
                "Closing incidents requires SOC_MANAGER or ADMIN privileges".to_string(),
            ));
        }

        let notes = req.notes.as_deref().unwrap_or("").trim();
        if notes.is_empty() {
            return Err(AppError::BadRequest(
                "Closure notes are required to close an incident".to_string(),
            ));
        }
        if notes.len() > 10000 {
            return Err(AppError::BadRequest(
                "Closure notes must not exceed 10000 characters".to_string(),
            ));
        }

        let mut tx = pool.begin().await.map_err(AppError::Database)?;

        let current = IncidentRepository::find_by_id_tx(&mut tx, id)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        Self::validate_incident_transition(&current.status, "CLOSED")?;

        let updated = IncidentRepository::close_tx(&mut tx, id, Some(user.id), Some(notes))
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Incident with ID '{}' not found", id)))?;

        UserRepository::record_audit_log_tx(
            &mut tx,
            Some(user.id),
            "INCIDENT_CLOSED",
            "INCIDENT",
            Some(&id.to_string()),
            None,
            serde_json::json!({
                "notes": notes,
            }),
        )
        .await?;

        tx.commit().await.map_err(AppError::Database)?;

        Ok(updated)
    }
}
