-- Phase 2.1.2: Restrict soc_app privileges on audit_logs to strictly SELECT and INSERT
-- Explicitly revoke REFERENCES, TRIGGER, UPDATE, DELETE, TRUNCATE

REVOKE REFERENCES, TRIGGER, UPDATE, DELETE, TRUNCATE ON audit_logs FROM soc_app;
GRANT SELECT, INSERT ON audit_logs TO soc_app;
