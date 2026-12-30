use crate::errors::AppError;
use crate::models::{
    Alert, CreateIncidentRequest, Incident, IncidentDetailResponse, IncidentFilterQuery,
    IncidentHistoryResponse, IncidentNote, IncidentTimelineEntry, PaginatedResponse,
};
use chrono::Utc;
use sqlx::{PgPool, QueryBuilder};
use uuid::Uuid;

pub struct IncidentRepository;

impl IncidentRepository {
    pub async fn create_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        req: &CreateIncidentRequest,
        created_by: Option<Uuid>,
    ) -> Result<Incident, AppError> {
        let identifier = format!(
            "INC-{}-{}",
            Utc::now().format("%Y%m%d"),
            &Uuid::new_v4().to_string()[..6].to_uppercase()
        );
        let severity = req.severity.as_deref().unwrap_or("MEDIUM").to_uppercase();
        let priority = req.priority.as_deref().unwrap_or("P3").to_uppercase();
        let metadata = req
            .metadata
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));
        let detection_ts = Utc::now();

        let incident = sqlx::query_as::<_, Incident>(
            r#"
            INSERT INTO incidents (
                incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, detection_timestamp, metadata,
                created_by_user_id
            )
            VALUES ($1, $2, $3, $4, $5, 'OPEN', $6, $7, $8, $9)
            RETURNING
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            "#,
        )
        .bind(identifier)
        .bind(&req.title)
        .bind(&req.description)
        .bind(severity)
        .bind(priority)
        .bind(req.assigned_analyst_id)
        .bind(detection_ts)
        .bind(metadata)
        .bind(created_by)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        // Link initial alerts if provided
        if let Some(alert_ids) = &req.alert_ids {
            for alert_id in alert_ids {
                // Verify alert exists
                let exists = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM alerts WHERE id = $1)",
                )
                .bind(alert_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::Database)?;

                if !exists {
                    return Err(AppError::NotFound(format!(
                        "Alert with ID '{}' not found",
                        alert_id
                    )));
                }

                sqlx::query(
                    r#"
                    INSERT INTO incident_alerts (incident_id, alert_id, associated_by_user_id)
                    VALUES ($1, $2, $3)
                    ON CONFLICT DO NOTHING
                    "#,
                )
                .bind(incident.id)
                .bind(alert_id)
                .bind(created_by)
                .execute(&mut **tx)
                .await
                .map_err(AppError::Database)?;
            }
        }

        // Record initial timeline event
        sqlx::query(
            r#"
            INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
            VALUES ($1, 'CREATION', NULL, 'OPEN', $2, 'Incident created')
            "#,
        )
        .bind(incident.id)
        .bind(created_by)
        .execute(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(incident)
    }

    pub async fn create(
        pool: &PgPool,
        req: &CreateIncidentRequest,
        created_by: Option<Uuid>,
    ) -> Result<Incident, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let incident = Self::create_tx(&mut tx, req, created_by).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(incident)
    }

    pub async fn find_by_id_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
    ) -> Result<Option<Incident>, AppError> {
        let row = sqlx::query_as::<_, Incident>(
            r#"
            SELECT
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            FROM incidents
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(row)
    }

    pub async fn find_by_id(pool: &PgPool, id: Uuid) -> Result<Option<Incident>, AppError> {
        let row = sqlx::query_as::<_, Incident>(
            r#"
            SELECT
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            FROM incidents
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(row)
    }

    pub async fn find_detail_by_id(
        pool: &PgPool,
        id: Uuid,
    ) -> Result<Option<IncidentDetailResponse>, AppError> {
        let incident = match Self::find_by_id(pool, id).await? {
            Some(inc) => inc,
            None => return Ok(None),
        };

        // Fetch associated alerts
        let alerts = sqlx::query_as::<_, Alert>(
            r#"
            SELECT
                a.id, a.alert_identifier, a.title, a.description, a.source, a.source_type,
                a.detection_timestamp, a.severity, a.category, a.assigned_analyst_id,
                a.status, a.confidence_score::FLOAT8 as confidence_score, a.related_incident_id,
                a.classification, a.is_simulated, a.raw_payload, a.metadata, a.created_by_user_id,
                a.acknowledgement_timestamp, a.resolution_timestamp, a.closure_timestamp,
                a.created_at, a.updated_at
            FROM alerts a
            JOIN incident_alerts ia ON ia.alert_id = a.id
            WHERE ia.incident_id = $1
            ORDER BY a.created_at DESC
            "#,
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        // Fetch notes
        let notes = sqlx::query_as::<_, IncidentNote>(
            r#"
            SELECT id, incident_id, user_id, note_type, content, created_at
            FROM incident_notes
            WHERE incident_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        // Fetch timeline
        let timeline = sqlx::query_as::<_, IncidentTimelineEntry>(
            r#"
            SELECT id, incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes, created_at
            FROM incident_timeline
            WHERE incident_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(Some(IncidentDetailResponse {
            incident,
            associated_alerts: alerts,
            notes,
            timeline,
        }))
    }

    pub async fn list(
        pool: &PgPool,
        filter: &IncidentFilterQuery,
    ) -> Result<PaginatedResponse<Incident>, AppError> {
        let page = filter.page.unwrap_or(1).max(1);
        let per_page = filter.per_page.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1) * per_page;

        let mut count_builder = QueryBuilder::new("SELECT COUNT(*) FROM incidents WHERE 1=1");
        if let Some(severity) = &filter.severity {
            count_builder.push(" AND UPPER(severity) = ");
            count_builder.push_bind(severity.to_uppercase());
        }
        if let Some(priority) = &filter.priority {
            count_builder.push(" AND UPPER(priority) = ");
            count_builder.push_bind(priority.to_uppercase());
        }
        if let Some(status) = &filter.status {
            count_builder.push(" AND UPPER(status) = ");
            count_builder.push_bind(status.to_uppercase());
        }
        if let Some(analyst_id) = filter.assigned_analyst_id {
            count_builder.push(" AND assigned_analyst_id = ");
            count_builder.push_bind(analyst_id);
        }
        if let Some(start_date) = filter.start_date {
            count_builder.push(" AND detection_timestamp >= ");
            count_builder.push_bind(start_date);
        }
        if let Some(end_date) = filter.end_date {
            count_builder.push(" AND detection_timestamp <= ");
            count_builder.push_bind(end_date);
        }

        let total: i64 = count_builder
            .build_query_scalar()
            .fetch_one(pool)
            .await
            .map_err(AppError::Database)?;

        let mut query_builder = QueryBuilder::new(
            r#"
            SELECT
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            FROM incidents
            WHERE 1=1
            "#,
        );

        if let Some(severity) = &filter.severity {
            query_builder.push(" AND UPPER(severity) = ");
            query_builder.push_bind(severity.to_uppercase());
        }
        if let Some(priority) = &filter.priority {
            query_builder.push(" AND UPPER(priority) = ");
            query_builder.push_bind(priority.to_uppercase());
        }
        if let Some(status) = &filter.status {
            query_builder.push(" AND UPPER(status) = ");
            query_builder.push_bind(status.to_uppercase());
        }
        if let Some(analyst_id) = filter.assigned_analyst_id {
            query_builder.push(" AND assigned_analyst_id = ");
            query_builder.push_bind(analyst_id);
        }
        if let Some(start_date) = filter.start_date {
            query_builder.push(" AND detection_timestamp >= ");
            query_builder.push_bind(start_date);
        }
        if let Some(end_date) = filter.end_date {
            query_builder.push(" AND detection_timestamp <= ");
            query_builder.push_bind(end_date);
        }

        query_builder.push(" ORDER BY created_at DESC LIMIT ");
        query_builder.push_bind(per_page);
        query_builder.push(" OFFSET ");
        query_builder.push_bind(offset);

        let items = query_builder
            .build_query_as::<Incident>()
            .fetch_all(pool)
            .await
            .map_err(AppError::Database)?;

        let total_pages = (total as f64 / per_page as f64).ceil() as i64;

        Ok(PaginatedResponse {
            items,
            total,
            page,
            per_page,
            total_pages: total_pages.max(1),
        })
    }

    pub async fn update_status_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        new_status: &str,
        previous_status: &str,
        user_id: Option<Uuid>,
        notes: Option<&str>,
        resolution_summary: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let is_contained = new_status.eq_ignore_ascii_case("CONTAINED");
        let is_resolved = new_status.eq_ignore_ascii_case("RESOLVED");
        let is_closed = new_status.eq_ignore_ascii_case("CLOSED");

        let updated = sqlx::query_as::<_, Incident>(
            r#"
            UPDATE incidents
            SET
                status = $1,
                updated_at = CURRENT_TIMESTAMP,
                containment_timestamp = CASE
                    WHEN $2 AND containment_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE containment_timestamp
                END,
                resolution_timestamp = CASE
                    WHEN $3 AND resolution_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE resolution_timestamp
                END,
                resolution_summary = CASE
                    WHEN $3 AND $6::TEXT IS NOT NULL THEN $6
                    ELSE resolution_summary
                END,
                closure_timestamp = CASE
                    WHEN $4 AND closure_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE closure_timestamp
                END
            WHERE id = $5
            RETURNING
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            "#,
        )
        .bind(new_status)
        .bind(is_contained)
        .bind(is_resolved)
        .bind(is_closed)
        .bind(id)
        .bind(resolution_summary)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if updated.is_some() {
            sqlx::query(
                r#"
                INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
                VALUES ($1, 'STATUS_CHANGE', $2, $3, $4, $5)
                "#,
            )
            .bind(id)
            .bind(previous_status)
            .bind(new_status)
            .bind(user_id)
            .bind(notes)
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;
        }

        Ok(updated)
    }

    pub async fn update_status(
        pool: &PgPool,
        id: Uuid,
        new_status: &str,
        previous_status: &str,
        user_id: Option<Uuid>,
        notes: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let updated = Self::update_status_tx(
            &mut tx,
            id,
            new_status,
            previous_status,
            user_id,
            notes,
            None,
        )
        .await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(updated)
    }

    pub async fn update_assignment_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        analyst_id: Option<Uuid>,
        performed_by: Option<Uuid>,
    ) -> Result<Option<Incident>, AppError> {
        let updated = sqlx::query_as::<_, Incident>(
            r#"
            UPDATE incidents
            SET
                assigned_analyst_id = $1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            RETURNING
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            "#,
        )
        .bind(analyst_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if updated.is_some() {
            let note = match analyst_id {
                Some(uid) => format!("Assigned to analyst {}", uid),
                None => "Incident unassigned".to_string(),
            };
            sqlx::query(
                r#"
                INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
                VALUES ($1, 'ASSIGNMENT', NULL, 'ASSIGNMENT_UPDATED', $2, $3)
                "#,
            )
            .bind(id)
            .bind(performed_by)
            .bind(note)
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;
        }

        Ok(updated)
    }

    pub async fn update_assignment(
        pool: &PgPool,
        id: Uuid,
        analyst_id: Option<Uuid>,
        performed_by: Option<Uuid>,
    ) -> Result<Option<Incident>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let updated = Self::update_assignment_tx(&mut tx, id, analyst_id, performed_by).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(updated)
    }

    pub async fn associate_alerts_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        incident_id: Uuid,
        alert_ids: &[Uuid],
        user_id: Option<Uuid>,
    ) -> Result<usize, AppError> {
        let mut count = 0;

        for alert_id in alert_ids {
            let exists =
                sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM alerts WHERE id = $1)")
                    .bind(alert_id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::Database)?;

            if !exists {
                return Err(AppError::NotFound(format!(
                    "Alert with ID '{}' not found",
                    alert_id
                )));
            }

            let res = sqlx::query(
                r#"
                INSERT INTO incident_alerts (incident_id, alert_id, associated_by_user_id)
                VALUES ($1, $2, $3)
                ON CONFLICT DO NOTHING
                "#,
            )
            .bind(incident_id)
            .bind(alert_id)
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;

            if res.rows_affected() > 0 {
                count += 1;
            }
        }

        if count > 0 {
            sqlx::query(
                r#"
                INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
                VALUES ($1, 'ALERT_ASSOCIATION', NULL, 'ALERTS_LINKED', $2, $3)
                "#,
            )
            .bind(incident_id)
            .bind(user_id)
            .bind(format!("Associated {} alert(s)", count))
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;
        }

        Ok(count)
    }

    pub async fn associate_alerts(
        pool: &PgPool,
        incident_id: Uuid,
        alert_ids: &[Uuid],
        user_id: Option<Uuid>,
    ) -> Result<usize, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let count = Self::associate_alerts_tx(&mut tx, incident_id, alert_ids, user_id).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(count)
    }

    pub async fn remove_alert_association_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        incident_id: Uuid,
        alert_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<bool, AppError> {
        let alert_exists =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM alerts WHERE id = $1)")
                .bind(alert_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::Database)?;

        if !alert_exists {
            return Err(AppError::NotFound(format!(
                "Alert with ID '{}' not found",
                alert_id
            )));
        }

        let res =
            sqlx::query("DELETE FROM incident_alerts WHERE incident_id = $1 AND alert_id = $2")
                .bind(incident_id)
                .bind(alert_id)
                .execute(&mut **tx)
                .await
                .map_err(AppError::Database)?;

        let removed = res.rows_affected() > 0;
        if !removed {
            return Err(AppError::NotFound(format!(
                "Alert '{}' is not associated with Incident '{}'",
                alert_id, incident_id
            )));
        }

        sqlx::query(
            r#"
            INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
            VALUES ($1, 'ALERT_DISSOCIATION', NULL, 'ALERT_UNLINKED', $2, $3)
            "#,
        )
        .bind(incident_id)
        .bind(user_id)
        .bind(format!("Removed alert association {}", alert_id))
        .execute(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(true)
    }

    pub async fn remove_alert_association(
        pool: &PgPool,
        incident_id: Uuid,
        alert_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<bool, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let removed =
            Self::remove_alert_association_tx(&mut tx, incident_id, alert_id, user_id).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(removed)
    }

    pub async fn add_note_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        incident_id: Uuid,
        user_id: Option<Uuid>,
        note_type: &str,
        content: &str,
    ) -> Result<IncidentNote, AppError> {
        let note = sqlx::query_as::<_, IncidentNote>(
            r#"
            INSERT INTO incident_notes (incident_id, user_id, note_type, content)
            VALUES ($1, $2, $3, $4)
            RETURNING id, incident_id, user_id, note_type, content, created_at
            "#,
        )
        .bind(incident_id)
        .bind(user_id)
        .bind(note_type)
        .bind(content)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(note)
    }

    pub async fn add_note(
        pool: &PgPool,
        incident_id: Uuid,
        user_id: Option<Uuid>,
        note_type: &str,
        content: &str,
    ) -> Result<IncidentNote, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let note = Self::add_note_tx(&mut tx, incident_id, user_id, note_type, content).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(note)
    }

    pub async fn get_history(
        pool: &PgPool,
        incident_id: Uuid,
    ) -> Result<IncidentHistoryResponse, AppError> {
        let timeline = sqlx::query_as::<_, IncidentTimelineEntry>(
            r#"
            SELECT id, incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes, created_at
            FROM incident_timeline
            WHERE incident_id = $1
            ORDER BY created_at ASC
            "#,
        )
        .bind(incident_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        let notes = sqlx::query_as::<_, IncidentNote>(
            r#"
            SELECT id, incident_id, user_id, note_type, content, created_at
            FROM incident_notes
            WHERE incident_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(incident_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(IncidentHistoryResponse {
            incident_id,
            timeline,
            notes,
        })
    }

    pub async fn resolve_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        user_id: Option<Uuid>,
        resolution_summary: &str,
        root_cause: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let updated = sqlx::query_as::<_, Incident>(
            r#"
            UPDATE incidents
            SET
                status = 'RESOLVED',
                resolution_summary = $1,
                root_cause = COALESCE($2, root_cause),
                resolution_timestamp = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $3
            RETURNING
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            "#,
        )
        .bind(resolution_summary)
        .bind(root_cause)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if updated.is_some() {
            sqlx::query(
                r#"
                INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
                VALUES ($1, 'STATUS_CHANGE', NULL, 'RESOLVED', $2, $3)
                "#,
            )
            .bind(id)
            .bind(user_id)
            .bind(format!("Incident resolved: {}", resolution_summary))
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;
        }

        Ok(updated)
    }

    pub async fn resolve(
        pool: &PgPool,
        id: Uuid,
        user_id: Option<Uuid>,
        resolution_summary: &str,
        root_cause: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let updated =
            Self::resolve_tx(&mut tx, id, user_id, resolution_summary, root_cause).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(updated)
    }

    pub async fn close_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        user_id: Option<Uuid>,
        notes: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let updated = sqlx::query_as::<_, Incident>(
            r#"
            UPDATE incidents
            SET
                status = 'CLOSED',
                closure_timestamp = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $1
            RETURNING
                id, incident_identifier, title, description, severity, priority,
                status, assigned_analyst_id, sla_policy_id, detection_timestamp,
                acknowledgement_timestamp, containment_timestamp, resolution_timestamp,
                closure_timestamp, sla_compliance_status, root_cause, resolution_notes,
                resolution_summary, is_simulated, metadata, created_by_user_id,
                created_at, updated_at
            "#,
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if updated.is_some() {
            sqlx::query(
                r#"
                INSERT INTO incident_timeline (incident_id, transition_type, previous_status, new_status, performed_by_user_id, notes)
                VALUES ($1, 'STATUS_CHANGE', NULL, 'CLOSED', $2, $3)
                "#,
            )
            .bind(id)
            .bind(user_id)
            .bind(notes.unwrap_or("Incident closed"))
            .execute(&mut **tx)
            .await
            .map_err(AppError::Database)?;
        }

        Ok(updated)
    }

    pub async fn close(
        pool: &PgPool,
        id: Uuid,
        user_id: Option<Uuid>,
        notes: Option<&str>,
    ) -> Result<Option<Incident>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let updated = Self::close_tx(&mut tx, id, user_id, notes).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(updated)
    }
}
