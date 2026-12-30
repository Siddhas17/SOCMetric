-- Phase 3.1: Historical Record Protection & Immutability Triggers for Investigation Data

-- 1. Create immutability trigger function for investigation history
CREATE OR REPLACE FUNCTION incident_history_immutable_trigger()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Incident timeline and investigation notes are immutable and append-only. Modification or deletion is strictly prohibited by security policy.';
END;
$$ LANGUAGE plpgsql;

-- 2. Apply immutability trigger to incident_timeline
DROP TRIGGER IF EXISTS trg_incident_timeline_immutable ON incident_timeline;
CREATE TRIGGER trg_incident_timeline_immutable
BEFORE UPDATE OR DELETE ON incident_timeline
FOR EACH ROW
EXECUTE FUNCTION incident_history_immutable_trigger();

-- 3. Apply immutability trigger to incident_notes
DROP TRIGGER IF EXISTS trg_incident_notes_immutable ON incident_notes;
CREATE TRIGGER trg_incident_notes_immutable
BEFORE UPDATE OR DELETE ON incident_notes
FOR EACH ROW
EXECUTE FUNCTION incident_history_immutable_trigger();

-- 4. Enforce strict least-privilege permissions on soc_app
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON incident_timeline FROM soc_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON incident_notes FROM soc_app;
GRANT SELECT, INSERT ON incident_timeline TO soc_app;
GRANT SELECT, INSERT ON incident_notes TO soc_app;
