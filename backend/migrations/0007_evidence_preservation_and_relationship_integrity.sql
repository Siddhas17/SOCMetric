-- Phase 3.2: Evidence Preservation, Foreign-Key Hardening, and Many-to-Many Relationship Authoritativeness

-- 1. Restrictive Foreign Keys on Investigation Evidence (Prevent Cascade Deletion)
-- An incident cannot be deleted while timeline entries or investigation notes exist.
ALTER TABLE incident_timeline DROP CONSTRAINT IF EXISTS incident_timeline_incident_id_fkey;
ALTER TABLE incident_timeline
    ADD CONSTRAINT incident_timeline_incident_id_fkey
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT;

ALTER TABLE incident_notes DROP CONSTRAINT IF EXISTS incident_notes_incident_id_fkey;
ALTER TABLE incident_notes
    ADD CONSTRAINT incident_notes_incident_id_fkey
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT;

-- 2. Restrictive Foreign Keys on Incident-Alert Association History
-- Neither an alert nor an incident can be deleted while an active association exists in incident_alerts.
ALTER TABLE incident_alerts DROP CONSTRAINT IF EXISTS incident_alerts_incident_id_fkey;
ALTER TABLE incident_alerts DROP CONSTRAINT IF EXISTS incident_alerts_alert_id_fkey;

ALTER TABLE incident_alerts
    ADD CONSTRAINT incident_alerts_incident_id_fkey
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE RESTRICT;

ALTER TABLE incident_alerts
    ADD CONSTRAINT incident_alerts_alert_id_fkey
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE RESTRICT;

-- 3. Deprecate alerts.related_incident_id and Clear Stale / Contradictory Pointers
-- incident_alerts is the sole authoritative many-to-many source of truth.
COMMENT ON COLUMN alerts.related_incident_id IS 'DEPRECATED: Many-to-many relationships are exclusively managed in incident_alerts. This column is preserved only for schema compatibility and must not be used in application logic.';

UPDATE alerts SET related_incident_id = NULL WHERE related_incident_id IS NOT NULL;

-- 4. Re-enforce Strict Runtime Grants on soc_app
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON audit_logs FROM soc_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON incident_timeline FROM soc_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON incident_notes FROM soc_app;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON incident_alerts FROM soc_app;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON incidents FROM soc_app;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON alerts FROM soc_app;

GRANT SELECT, INSERT ON audit_logs TO soc_app;
GRANT SELECT, INSERT ON incident_timeline TO soc_app;
GRANT SELECT, INSERT ON incident_notes TO soc_app;
GRANT SELECT, INSERT, DELETE ON incident_alerts TO soc_app;
GRANT SELECT, INSERT, UPDATE ON incidents TO soc_app;
GRANT SELECT, INSERT, UPDATE ON alerts TO soc_app;
