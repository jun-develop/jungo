package domain

// Permission codes ("resource:action") for the audit feature.
const (
	AuditLogsRead = "audit_logs:read"
)

// Permissions lists all permission codes for the audit feature.
var Permissions = []string{
	AuditLogsRead,
}
