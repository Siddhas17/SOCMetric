-- Phase 3: Alert & Incident Management Schema Enhancements

-- 1. Alerts Table Enhancements
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS source_type VARCHAR(64) NOT NULL DEFAULT 'SIEM';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS acknowledgement_timestamp TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolution_timestamp TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS closure_timestamp TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL;

-- Normalize existing default values
ALTER TABLE alerts ALTER COLUMN status SET DEFAULT 'NEW';
ALTER TABLE alerts ALTER COLUMN severity SET DEFAULT 'MEDIUM';

-- 2. Incidents Table Enhancements
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolution_summary TEXT;

-- Normalize existing default values
ALTER TABLE incidents ALTER COLUMN status SET DEFAULT 'OPEN';
ALTER TABLE incidents ALTER COLUMN severity SET DEFAULT 'MEDIUM';
ALTER TABLE incidents ALTER COLUMN priority SET DEFAULT 'P3';

-- 3. Incident-Alerts Relationship Table (Many-to-Many)
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    associated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    associated_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE INDEX IF NOT EXISTS idx_incident_alerts_incident_id ON incident_alerts (incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert_id ON incident_alerts (alert_id);

-- 4. Incident Notes Table (Investigation & Collaboration notes)
CREATE TABLE IF NOT EXISTS incident_notes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    note_type VARCHAR(64) NOT NULL DEFAULT 'INVESTIGATION',
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident_id ON incident_notes (incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_notes_created_at ON incident_notes (created_at DESC);

-- 5. Additional Performance Indexes
CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts (source);
CREATE INDEX IF NOT EXISTS idx_alerts_source_type ON alerts (source_type);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_priority ON incidents (priority);
CREATE INDEX IF NOT EXISTS idx_incident_timeline_incident_id ON incident_timeline (incident_id);

-- 6. Runtime Permissions for soc_app
GRANT SELECT, INSERT, UPDATE ON alerts TO soc_app;
GRANT SELECT, INSERT, UPDATE ON incidents TO soc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON incident_alerts TO soc_app;
GRANT SELECT, INSERT ON incident_notes TO soc_app;
GRANT SELECT, INSERT ON incident_timeline TO soc_app;

-- Ensure soc_app cannot alter or delete historical timeline or notes
REVOKE UPDATE, DELETE, TRUNCATE ON incident_timeline FROM soc_app;
REVOKE UPDATE, DELETE, TRUNCATE ON incident_notes FROM soc_app;
