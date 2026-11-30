package domain

// Permission codes ("resource:action") for the user feature.
const (
	UsersRead   = "users:read"
	UsersCreate = "users:create"
	UsersUpdate = "users:update"
	UsersDelete = "users:delete"
)

// Permissions lists all permission codes for the user feature.
var Permissions = []string{
	UsersRead,
	UsersCreate,
	UsersUpdate,
	UsersDelete,
}
