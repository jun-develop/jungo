-- =============================================================================
-- AUDIT_LOGS TABLE
-- What changed, who changed it and when. The services write it through auditlog.Recorder, inside
-- the transaction that makes the change. Rows older than 30 days are deleted by audit:cleanup-logs.
-- =============================================================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_uuid  UUID,
    action      VARCHAR(50) NOT NULL,
    entity_type VARCHAR(63) NOT NULL,
    entity_id   VARCHAR(64) NOT NULL,
    changes     JSONB NOT NULL DEFAULT '{}',
    trace_id    VARCHAR(64)
);

COMMENT ON COLUMN audit_logs.actor_uuid IS 'UUID of the acting user; NULL for a console command or system job';
COMMENT ON COLUMN audit_logs.action IS 'Operation verb: create | update | delete, or a feature action (e.g. set_roles, change_password)';
COMMENT ON COLUMN audit_logs.entity_type IS 'Target resource table/type name (e.g. users, roles)';
COMMENT ON COLUMN audit_logs.entity_id IS 'Public identifier of the affected record (typically its UUID string)';
COMMENT ON COLUMN audit_logs.changes IS 'Default {}; {"<field>": {"before": ..., "after": ...}} for each changed value; never stores secrets';
COMMENT ON COLUMN audit_logs.trace_id IS 'Request trace ID correlating the audit entry with application logs; NULL outside HTTP requests';

-- Lists page newest first within an entity or an actor; created_at alone serves audit:cleanup-logs.
CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs (entity_type, entity_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs (actor_uuid, created_at DESC, id DESC) WHERE actor_uuid IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at);

-- =============================================================================
-- PERMISSIONS
-- The code in internal/features/audit/domain/permission.go, granted to super_admin.
-- =============================================================================

INSERT INTO permissions (code, group_code) VALUES
    ('audit_logs:read', 'audit_logs')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_code)
SELECT r.id, p.code
FROM roles r
JOIN permissions p ON p.code = 'audit_logs:read'
WHERE r.code = 'super_admin'
ON CONFLICT DO NOTHING;
