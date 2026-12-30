#![allow(deprecated)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertSeverity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
            Self::Informational => write!(f, "INFORMATIONAL"),
        }
    }
}

impl FromStr for AlertSeverity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "CRITICAL" => Ok(Self::Critical),
            "HIGH" => Ok(Self::High),
            "MEDIUM" => Ok(Self::Medium),
            "LOW" => Ok(Self::Low),
            "INFORMATIONAL" | "INFO" => Ok(Self::Informational),
            _ => Err(format!("Invalid alert severity: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertStatus {
    New,
    Acknowledged,
    InProgress,
    Resolved,
    Closed,
}

impl fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::New => write!(f, "NEW"),
            Self::Acknowledged => write!(f, "ACKNOWLEDGED"),
            Self::InProgress => write!(f, "IN_PROGRESS"),
            Self::Resolved => write!(f, "RESOLVED"),
            Self::Closed => write!(f, "CLOSED"),
        }
    }
}

impl FromStr for AlertStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().replace(['-', ' '], "_").as_str() {
            "NEW" => Ok(Self::New),
            "ACKNOWLEDGED" | "ACK" => Ok(Self::Acknowledged),
            "IN_PROGRESS" | "INVESTIGATING" => Ok(Self::InProgress),
            "RESOLVED" => Ok(Self::Resolved),
            "CLOSED" | "FALSE_POSITIVE" => Ok(Self::Closed),
            _ => Err(format!("Invalid alert status: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
#[allow(deprecated)]
pub struct Alert {
    pub id: Uuid,
    pub alert_identifier: String,
    pub title: String,
    pub description: Option<String>,
    pub source: String,
    pub source_type: String,
    pub detection_timestamp: DateTime<Utc>,
    pub severity: String,
    pub category: String,
    pub assigned_analyst_id: Option<Uuid>,
    pub status: String,
    pub confidence_score: f64,
    /// DEPRECATED: Preserved for legacy schema compatibility only.
    /// The incident_alerts table is the sole authoritative many-to-many source of truth.
    #[deprecated(note = "Legacy single-incident pointer. Use associated_incident_ids instead.")]
    #[sqlx(default)]
    pub related_incident_id: Option<Uuid>,
    /// Authoritative list of all incident IDs associated with this alert via `incident_alerts`.
    #[sqlx(default)]
    pub associated_incident_ids: Vec<Uuid>,
    pub classification: Option<String>,
    pub is_simulated: bool,
    pub raw_payload: serde_json::Value,
    pub metadata: serde_json::Value,
    pub created_by_user_id: Option<Uuid>,
    pub acknowledgement_timestamp: Option<DateTime<Utc>>,
    pub resolution_timestamp: Option<DateTime<Utc>>,
    pub closure_timestamp: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAlertRequest {
    pub title: String,
    pub description: Option<String>,
    pub source: String,
    pub source_type: Option<String>,
    pub severity: Option<String>,
    pub category: Option<String>,
    pub confidence_score: Option<f64>,
    pub assigned_analyst_id: Option<Uuid>,
    pub metadata: Option<serde_json::Value>,
    pub detection_timestamp: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateAlertStatusRequest {
    pub status: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssignAlertRequest {
    pub analyst_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AlertFilterQuery {
    pub severity: Option<String>,
    pub status: Option<String>,
    pub source: Option<String>,
    pub source_type: Option<String>,
    pub assigned_analyst_id: Option<Uuid>,
    pub start_date: Option<DateTime<Utc>>,
    pub end_date: Option<DateTime<Utc>>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
    pub total_pages: i64,
}
