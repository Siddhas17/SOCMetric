use crate::errors::AppError;
use crate::models::{Alert, AlertFilterQuery, CreateAlertRequest, Incident, PaginatedResponse};
use chrono::Utc;
use sqlx::{PgPool, QueryBuilder, Row};
use uuid::Uuid;

pub struct AlertRepository;

impl AlertRepository {
    pub async fn create_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        req: &CreateAlertRequest,
        created_by: Option<Uuid>,
    ) -> Result<Alert, AppError> {
        let identifier = format!(
            "ALT-{}-{}",
            Utc::now().format("%Y%m%d"),
            &Uuid::new_v4().to_string()[..6].to_uppercase()
        );
        let detection_ts = req.detection_timestamp.unwrap_or_else(Utc::now);
        let source_type = req.source_type.as_deref().unwrap_or("SIEM").to_uppercase();
        let severity = req.severity.as_deref().unwrap_or("MEDIUM").to_uppercase();
        let category = req
            .category
            .as_deref()
            .unwrap_or("SECURITY_ALERT")
            .to_string();
        let confidence = req.confidence_score.unwrap_or(0.85);
        let metadata = req
            .metadata
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));

        let row = sqlx::query_as::<_, Alert>(
            r#"
            INSERT INTO alerts (
                alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score, metadata, raw_payload, created_by_user_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'NEW', $10, $11, $11, $12)
            RETURNING
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            "#,
        )
        .bind(identifier)
        .bind(&req.title)
        .bind(&req.description)
        .bind(&req.source)
        .bind(source_type)
        .bind(detection_ts)
        .bind(severity)
        .bind(category)
        .bind(req.assigned_analyst_id)
        .bind(confidence)
        .bind(metadata)
        .bind(created_by)
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        Ok(row)
    }

    pub async fn create(
        pool: &PgPool,
        req: &CreateAlertRequest,
        created_by: Option<Uuid>,
    ) -> Result<Alert, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let alert = Self::create_tx(&mut tx, req, created_by).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(alert)
    }

    pub async fn find_by_id_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
    ) -> Result<Option<Alert>, AppError> {
        let row = sqlx::query_as::<_, Alert>(
            r#"
            SELECT
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            FROM alerts
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if let Some(mut alert) = row {
            let inc_ids = sqlx::query_scalar::<_, Uuid>(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = $1 ORDER BY associated_at ASC",
            )
            .bind(alert.id)
            .fetch_all(&mut **tx)
            .await
            .map_err(AppError::Database)?;

            alert.associated_incident_ids = inc_ids;
            #[allow(deprecated)]
            {
                alert.related_incident_id = None;
            }
            Ok(Some(alert))
        } else {
            Ok(None)
        }
    }

    pub async fn find_by_id(pool: &PgPool, id: Uuid) -> Result<Option<Alert>, AppError> {
        let row = sqlx::query_as::<_, Alert>(
            r#"
            SELECT
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            FROM alerts
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::Database)?;

        if let Some(mut alert) = row {
            let inc_ids = sqlx::query_scalar::<_, Uuid>(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = $1 ORDER BY associated_at ASC",
            )
            .bind(alert.id)
            .fetch_all(pool)
            .await
            .map_err(AppError::Database)?;

            alert.associated_incident_ids = inc_ids;
            #[allow(deprecated)]
            {
                alert.related_incident_id = None;
            }
            Ok(Some(alert))
        } else {
            Ok(None)
        }
    }

    pub async fn list(
        pool: &PgPool,
        filter: &AlertFilterQuery,
    ) -> Result<PaginatedResponse<Alert>, AppError> {
        let page = filter.page.unwrap_or(1).max(1);
        let per_page = filter.per_page.unwrap_or(20).clamp(1, 100);
        let offset = (page - 1) * per_page;

        // Build count query
        let mut count_builder = QueryBuilder::new("SELECT COUNT(*) FROM alerts WHERE 1=1");
        if let Some(severity) = &filter.severity {
            count_builder.push(" AND UPPER(severity) = ");
            count_builder.push_bind(severity.to_uppercase());
        }
        if let Some(status) = &filter.status {
            count_builder.push(" AND UPPER(status) = ");
            count_builder.push_bind(status.to_uppercase());
        }
        if let Some(source) = &filter.source {
            count_builder.push(" AND source ILIKE ");
            count_builder.push_bind(format!("%{}%", source));
        }
        if let Some(source_type) = &filter.source_type {
            count_builder.push(" AND UPPER(source_type) = ");
            count_builder.push_bind(source_type.to_uppercase());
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

        // Build items query
        let mut query_builder = QueryBuilder::new(
            r#"
            SELECT
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            FROM alerts
            WHERE 1=1
            "#,
        );

        if let Some(severity) = &filter.severity {
            query_builder.push(" AND UPPER(severity) = ");
            query_builder.push_bind(severity.to_uppercase());
        }
        if let Some(status) = &filter.status {
            query_builder.push(" AND UPPER(status) = ");
            query_builder.push_bind(status.to_uppercase());
        }
        if let Some(source) = &filter.source {
            query_builder.push(" AND source ILIKE ");
            query_builder.push_bind(format!("%{}%", source));
        }
        if let Some(source_type) = &filter.source_type {
            query_builder.push(" AND UPPER(source_type) = ");
            query_builder.push_bind(source_type.to_uppercase());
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

        let mut items = query_builder
            .build_query_as::<Alert>()
            .fetch_all(pool)
            .await
            .map_err(AppError::Database)?;

        let alert_ids: Vec<Uuid> = items.iter().map(|a| a.id).collect();
        if !alert_ids.is_empty() {
            let links = sqlx::query(
                "SELECT alert_id, incident_id FROM incident_alerts WHERE alert_id = ANY($1) ORDER BY associated_at ASC",
            )
            .bind(&alert_ids)
            .fetch_all(pool)
            .await
            .map_err(AppError::Database)?;

            let mut map: std::collections::HashMap<Uuid, Vec<Uuid>> =
                std::collections::HashMap::new();
            for link in links {
                let aid: Uuid = link.get("alert_id");
                let iid: Uuid = link.get("incident_id");
                map.entry(aid).or_default().push(iid);
            }

            for item in &mut items {
                item.associated_incident_ids = map.remove(&item.id).unwrap_or_default();
                #[allow(deprecated)]
                {
                    item.related_incident_id = None;
                }
            }
        }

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
    ) -> Result<Option<Alert>, AppError> {
        let is_ack = new_status.eq_ignore_ascii_case("ACKNOWLEDGED");
        let is_resolved = new_status.eq_ignore_ascii_case("RESOLVED");
        let is_closed = new_status.eq_ignore_ascii_case("CLOSED");

        let row = sqlx::query_as::<_, Alert>(
            r#"
            UPDATE alerts
            SET
                status = $1,
                updated_at = CURRENT_TIMESTAMP,
                acknowledgement_timestamp = CASE
                    WHEN $2 AND acknowledgement_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE acknowledgement_timestamp
                END,
                resolution_timestamp = CASE
                    WHEN $3 AND resolution_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE resolution_timestamp
                END,
                closure_timestamp = CASE
                    WHEN $4 AND closure_timestamp IS NULL THEN CURRENT_TIMESTAMP
                    ELSE closure_timestamp
                END
            WHERE id = $5
            RETURNING
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            "#,
        )
        .bind(new_status)
        .bind(is_ack)
        .bind(is_resolved)
        .bind(is_closed)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if let Some(mut alert) = row {
            let inc_ids = sqlx::query_scalar::<_, Uuid>(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = $1 ORDER BY associated_at ASC",
            )
            .bind(alert.id)
            .fetch_all(&mut **tx)
            .await
            .map_err(AppError::Database)?;

            alert.associated_incident_ids = inc_ids;
            #[allow(deprecated)]
            {
                alert.related_incident_id = None;
            }
            Ok(Some(alert))
        } else {
            Ok(None)
        }
    }

    pub async fn update_status(
        pool: &PgPool,
        id: Uuid,
        new_status: &str,
    ) -> Result<Option<Alert>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let row = Self::update_status_tx(&mut tx, id, new_status).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(row)
    }

    pub async fn update_assignment_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        analyst_id: Option<Uuid>,
    ) -> Result<Option<Alert>, AppError> {
        let row = sqlx::query_as::<_, Alert>(
            r#"
            UPDATE alerts
            SET
                assigned_analyst_id = $1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            RETURNING
                id, alert_identifier, title, description, source, source_type,
                detection_timestamp, severity, category, assigned_analyst_id,
                status, confidence_score::FLOAT8 as confidence_score, related_incident_id,
                classification, is_simulated, raw_payload, metadata, created_by_user_id,
                acknowledgement_timestamp, resolution_timestamp, closure_timestamp,
                created_at, updated_at
            "#,
        )
        .bind(analyst_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::Database)?;

        if let Some(mut alert) = row {
            let inc_ids = sqlx::query_scalar::<_, Uuid>(
                "SELECT incident_id FROM incident_alerts WHERE alert_id = $1 ORDER BY associated_at ASC",
            )
            .bind(alert.id)
            .fetch_all(&mut **tx)
            .await
            .map_err(AppError::Database)?;

            alert.associated_incident_ids = inc_ids;
            #[allow(deprecated)]
            {
                alert.related_incident_id = None;
            }
            Ok(Some(alert))
        } else {
            Ok(None)
        }
    }

    pub async fn update_assignment(
        pool: &PgPool,
        id: Uuid,
        analyst_id: Option<Uuid>,
    ) -> Result<Option<Alert>, AppError> {
        let mut tx = pool.begin().await.map_err(AppError::Database)?;
        let row = Self::update_assignment_tx(&mut tx, id, analyst_id).await?;
        tx.commit().await.map_err(AppError::Database)?;
        Ok(row)
    }

    pub async fn find_associated_incidents(
        pool: &PgPool,
        alert_id: Uuid,
    ) -> Result<Vec<Incident>, AppError> {
        let incidents = sqlx::query_as::<_, Incident>(
            r#"
            SELECT
                i.id, i.incident_identifier, i.title, i.description, i.severity, i.priority,
                i.status, i.assigned_analyst_id, i.sla_policy_id, i.detection_timestamp,
                i.acknowledgement_timestamp, i.containment_timestamp, i.resolution_timestamp,
                i.closure_timestamp, i.sla_compliance_status, i.root_cause, i.resolution_notes,
                i.resolution_summary, i.is_simulated, i.metadata, i.created_by_user_id,
                i.created_at, i.updated_at
            FROM incidents i
            JOIN incident_alerts ia ON ia.incident_id = i.id
            WHERE ia.alert_id = $1
            ORDER BY ia.associated_at ASC
            "#,
        )
        .bind(alert_id)
        .fetch_all(pool)
        .await
        .map_err(AppError::Database)?;

        Ok(incidents)
    }
}
