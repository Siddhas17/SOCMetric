use super::alert::Alert;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl fmt::Display for IncidentSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
        }
    }
}

impl FromStr for IncidentSeverity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "CRITICAL" => Ok(Self::Critical),
            "HIGH" => Ok(Self::High),
            "MEDIUM" => Ok(Self::Medium),
            "LOW" => Ok(Self::Low),
            _ => Err(format!("Invalid incident severity: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentPriority {
    P1,
    P2,
    P3,
    P4,
}

impl fmt::Display for IncidentPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::P1 => write!(f, "P1"),
            Self::P2 => write!(f, "P2"),
            Self::P3 => write!(f, "P3"),
            Self::P4 => write!(f, "P4"),
        }
    }
}

impl FromStr for IncidentPriority {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "P1" => Ok(Self::P1),
            "P2" => Ok(Self::P2),
            "P3" => Ok(Self::P3),
            "P4" => Ok(Self::P4),
            _ => Err(format!("Invalid incident priority: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed,
}

impl fmt::Display for IncidentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => write!(f, "OPEN"),
            Self::Investigating => write!(f, "INVESTIGATING"),
            Self::Contained => write!(f, "CONTAINED"),
            Self::Resolved => write!(f, "RESOLVED"),
            Self::Closed => write!(f, "CLOSED"),
        }
    }
}

impl FromStr for IncidentStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "OPEN" | "NEW" => Ok(Self::Open),
            "INVESTIGATING" | "ACKNOWLEDGED" => Ok(Self::Investigating),
            "CONTAINED" => Ok(Self::Contained),
            "RESOLVED" => Ok(Self::Resolved),
            "CLOSED" => Ok(Self::Closed),
            _ => Err(format!("Invalid incident status: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Incident {
    pub id: Uuid,
    pub incident_identifier: String,
    pub title: String,
    pub description: Option<String>,
    pub severity: String,
    pub priority: String,
    pub status: String,
    pub assigned_analyst_id: Option<Uuid>,
    pub sla_policy_id: Option<Uuid>,
    pub detection_timestamp: DateTime<Utc>,
    pub acknowledgement_timestamp: Option<DateTime<Utc>>,
    pub containment_timestamp: Option<DateTime<Utc>>,
    pub resolution_timestamp: Option<DateTime<Utc>>,
    pub closure_timestamp: Option<DateTime<Utc>>,
    pub sla_compliance_status: String,
    pub root_cause: Option<String>,
    pub resolution_notes: Option<String>,
    pub resolution_summary: Option<String>,
    pub is_simulated: bool,
    pub metadata: serde_json::Value,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct IncidentNote {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub user_id: Option<Uuid>,
    pub note_type: String,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct IncidentTimelineEntry {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub transition_type: String,
    pub previous_status: Option<String>,
    pub new_status: String,
    pub performed_by_user_id: Option<Uuid>,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateIncidentRequest {
    pub title: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub priority: Option<String>,
    pub assigned_analyst_id: Option<Uuid>,
    pub alert_ids: Option<Vec<Uuid>>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateIncidentStatusRequest {
    pub status: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssignIncidentRequest {
    pub analyst_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssociateAlertsRequest {
    pub alert_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddIncidentNoteRequest {
    pub content: String,
    pub note_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveIncidentRequest {
    pub resolution_summary: String,
    pub root_cause: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloseIncidentRequest {
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IncidentFilterQuery {
    pub severity: Option<String>,
    pub priority: Option<String>,
    pub status: Option<String>,
    pub assigned_analyst_id: Option<Uuid>,
    pub start_date: Option<DateTime<Utc>>,
    pub end_date: Option<DateTime<Utc>>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentDetailResponse {
    pub incident: Incident,
    pub associated_alerts: Vec<Alert>,
    pub notes: Vec<IncidentNote>,
    pub timeline: Vec<IncidentTimelineEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentHistoryResponse {
    pub incident_id: Uuid,
    pub timeline: Vec<IncidentTimelineEntry>,
    pub notes: Vec<IncidentNote>,
}
