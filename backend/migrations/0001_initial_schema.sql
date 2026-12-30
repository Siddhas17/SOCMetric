-- SOC Analytics Platform - Initial Schema Migration
-- Compatible with PostgreSQL 14+

-- Enable UUID extension if not already enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Users Table
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(64) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(128) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 2. Roles Table
CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(64) UNIQUE NOT NULL,
    description TEXT,
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 3. User Roles Mapping
CREATE TABLE IF NOT EXISTS user_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, role_id)
);

-- 4. Detection Sources (SIEM, EDR, Network telemetry)
CREATE TABLE IF NOT EXISTS detection_sources (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(128) UNIQUE NOT NULL,
    source_type VARCHAR(64) NOT NULL, -- 'SIEM', 'EDR', 'NDR', 'Firewall', 'Cloud'
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 5. Detection Rules
CREATE TABLE IF NOT EXISTS detection_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    rule_code VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    category VARCHAR(128) NOT NULL,
    attack_technique VARCHAR(64), -- MITRE ATT&CK technique e.g. T1110 (Brute Force)
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium',
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 6. SLA Policies
CREATE TABLE IF NOT EXISTS sla_policies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    severity VARCHAR(32) UNIQUE NOT NULL, -- 'Critical', 'High', 'Medium', 'Low', 'Informational'
    max_mtta_minutes INT NOT NULL,        -- Target Mean Time to Acknowledge
    max_mttr_minutes INT NOT NULL,        -- Target Mean Time to Respond/Resolve
    escalation_tier INT NOT NULL DEFAULT 1,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 7. Incidents Table
CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_identifier VARCHAR(64) UNIQUE NOT NULL, -- e.g. INC-2026-0001
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium', -- 'Critical', 'High', 'Medium', 'Low'
    priority VARCHAR(16) NOT NULL DEFAULT 'P3',      -- 'P1', 'P2', 'P3', 'P4'
    status VARCHAR(32) NOT NULL DEFAULT 'New',       -- 'New', 'Acknowledged', 'Investigating', 'Contained', 'Resolved', 'Closed'
    assigned_analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
    sla_policy_id UUID REFERENCES sla_policies(id) ON DELETE SET NULL,
    detection_timestamp TIMESTAMPTZ NOT NULL,
    acknowledgement_timestamp TIMESTAMPTZ,
    containment_timestamp TIMESTAMPTZ,
    resolution_timestamp TIMESTAMPTZ,
    closure_timestamp TIMESTAMPTZ,
    sla_compliance_status VARCHAR(32) NOT NULL DEFAULT 'Compliant', -- 'Compliant', 'AtRisk', 'Breached'
    root_cause TEXT,
    resolution_notes TEXT,
    is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 8. Alerts Table
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    alert_identifier VARCHAR(64) UNIQUE NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    source VARCHAR(128) NOT NULL,
    detection_timestamp TIMESTAMPTZ NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium', -- 'Critical', 'High', 'Medium', 'Low', 'Informational'
    category VARCHAR(128) NOT NULL,
    assigned_analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'New',      -- 'New', 'Acknowledged', 'Investigating', 'Escalated', 'Resolved', 'False Positive'
    confidence_score NUMERIC(5, 2) NOT NULL DEFAULT 0.85,
    related_incident_id UUID REFERENCES incidents(id) ON DELETE SET NULL,
    classification VARCHAR(32) DEFAULT 'Unclassified', -- 'True Positive', 'False Positive', 'Benign True Positive'
    is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
    raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 9. Incident Timeline (Audit trail of state transitions)
CREATE TABLE IF NOT EXISTS incident_timeline (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    transition_type VARCHAR(64) NOT NULL,
    previous_status VARCHAR(32),
    new_status VARCHAR(32) NOT NULL,
    performed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 10. Analyst Activities
CREATE TABLE IF NOT EXISTS analyst_activities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    analyst_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    incident_id UUID REFERENCES incidents(id) ON DELETE SET NULL,
    activity_type VARCHAR(64) NOT NULL,
    duration_minutes INT NOT NULL DEFAULT 0,
    details TEXT,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 11. Performance Metrics Snapshots
CREATE TABLE IF NOT EXISTS performance_metrics_snapshot (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    period_start TIMESTAMPTZ NOT NULL,
    period_end TIMESTAMPTZ NOT NULL,
    calculation_timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    mttd_seconds NUMERIC(12, 2) NOT NULL DEFAULT 0,
    mtta_seconds NUMERIC(12, 2) NOT NULL DEFAULT 0,
    mttr_seconds NUMERIC(12, 2) NOT NULL DEFAULT 0,
    mtt_resolve_seconds NUMERIC(12, 2) NOT NULL DEFAULT 0,
    false_positive_rate NUMERIC(6, 2), -- Nullable if ground truth unavailable
    precision_rate NUMERIC(6, 2),
    recall_rate NUMERIC(6, 2),
    sla_compliance_pct NUMERIC(6, 2) NOT NULL DEFAULT 100.0,
    total_alerts INT NOT NULL DEFAULT 0,
    total_incidents INT NOT NULL DEFAULT 0,
    resolved_incidents INT NOT NULL DEFAULT 0,
    is_simulated_included BOOLEAN NOT NULL DEFAULT FALSE
);

-- 12. Anomaly Records
CREATE TABLE IF NOT EXISTS anomaly_records (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    anomaly_type VARCHAR(128) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium',
    affected_metric VARCHAR(64) NOT NULL,
    observed_value NUMERIC(12, 4) NOT NULL,
    expected_value NUMERIC(12, 4) NOT NULL,
    z_score NUMERIC(8, 4),
    confidence_level NUMERIC(5, 2) NOT NULL DEFAULT 0.90,
    recommended_action TEXT NOT NULL,
    detection_timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(32) NOT NULL DEFAULT 'Open' -- 'Open', 'Acknowledged', 'Resolved'
);

-- 13. Forecast Records
CREATE TABLE IF NOT EXISTS forecast_records (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    generated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    forecast_metric VARCHAR(64) NOT NULL,
    target_timestamp TIMESTAMPTZ NOT NULL,
    predicted_value NUMERIC(12, 4) NOT NULL,
    confidence_lower NUMERIC(12, 4),
    confidence_upper NUMERIC(12, 4),
    model_algorithm VARCHAR(64) NOT NULL DEFAULT 'DoubleExponentialSmoothing',
    is_insufficient_data BOOLEAN NOT NULL DEFAULT FALSE
);

-- 14. Recommendations
CREATE TABLE IF NOT EXISTS recommendations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    problem_identified TEXT NOT NULL,
    supporting_metric VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium',
    root_cause_hypothesis TEXT NOT NULL,
    suggested_action TEXT NOT NULL,
    expected_operational_benefit TEXT NOT NULL,
    priority VARCHAR(16) NOT NULL DEFAULT 'P2',
    status VARCHAR(32) NOT NULL DEFAULT 'Pending', -- 'Pending', 'InReview', 'Implemented', 'Dismissed'
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 15. Notifications
CREATE TABLE IF NOT EXISTS notifications (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    recipient_id UUID REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    notification_type VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Info',
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 16. Audit Logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(128) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(128),
    ip_address VARCHAR(45),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 17. Ingestion Jobs
CREATE TABLE IF NOT EXISTS ingestion_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    source_format VARCHAR(32) NOT NULL, -- 'CSV', 'JSON', 'SIMULATOR', 'API'
    filename VARCHAR(255),
    total_records INT NOT NULL DEFAULT 0,
    successful_records INT NOT NULL DEFAULT 0,
    failed_records INT NOT NULL DEFAULT 0,
    error_summary TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ,
    performed_by UUID REFERENCES users(id) ON DELETE SET NULL
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_alerts_detection_timestamp ON alerts (detection_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_alerts_assigned_analyst ON alerts (assigned_analyst_id);
CREATE INDEX IF NOT EXISTS idx_alerts_simulated ON alerts (is_simulated);

CREATE INDEX IF NOT EXISTS idx_incidents_detection_timestamp ON incidents (detection_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_assigned_analyst ON incidents (assigned_analyst_id);
CREATE INDEX IF NOT EXISTS idx_incidents_simulated ON incidents (is_simulated);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_unread ON notifications (recipient_id, is_read);
