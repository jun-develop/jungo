package domain

// Permission is a row in the permissions table.
type Permission struct {
	Code  string
	Group string
}

// Permission codes ("resource:action") for the access feature.
const (
	RolesRead   = "roles:read"
	RolesCreate = "roles:create"
	RolesUpdate = "roles:update"
	RolesDelete = "roles:delete"
	RolesAssign = "roles:assign"
)

// Permissions lists all permission codes for the access feature.
var Permissions = []string{
	RolesRead,
	RolesCreate,
	RolesUpdate,
	RolesDelete,
	RolesAssign,
}

// PermissionGroup is a group of permissions, as shown in the UI.
type PermissionGroup struct {
	Code        string
	Permissions []Permission
}

// GroupPermissions groups perms by Group, keeping the order in which groups first appear.
func GroupPermissions(perms []Permission) []PermissionGroup {
	var groups []PermissionGroup
	index := make(map[string]int)

	for _, p := range perms {
		i, ok := index[p.Group]
		if !ok {
			i = len(groups)
			index[p.Group] = i
			groups = append(groups, PermissionGroup{Code: p.Group})
		}

		groups[i].Permissions = append(groups[i].Permissions, p)
	}

	return groups
}
