package actor

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/jun-develop/junkit/response"
	"github.com/jun-develop/junkit/slicex"
)

// Errors the actor checks return.
var (
	ErrForbidden                = response.New(response.Forbidden, "insufficient_permission")
	ErrCannotManageStrongerUser = response.New(response.Forbidden, "cannot_manage_stronger_user")
)

// PermissionCode is a typed permission code for API DTOs (e.g. "users:read").
type PermissionCode string

// PermissionCodes converts domain strings to DTO codes for responses (e.g. []string{"users:read"} -> []PermissionCode).
func PermissionCodes(codes []string) []PermissionCode {
	return slicex.Map(codes, func(c string) PermissionCode {
		return PermissionCode(c)
	})
}

// CodeStrings converts request DTO codes back to domain strings (e.g. []PermissionCode -> []string).
func CodeStrings(codes []PermissionCode) []string {
	return slicex.Map(codes, func(c PermissionCode) string {
		return string(c)
	})
}

// Actor is the authenticated user of a request and the permission codes they hold.
type Actor struct {
	UserID      int64
	UserUUID    uuid.UUID
	Permissions []string
}

// Has reports whether the actor holds permission.
func (a *Actor) Has(permission string) bool {
	return slices.Contains(a.Permissions, permission)
}

// Is reports whether the actor is the user userUUID.
func (a *Actor) Is(userUUID uuid.UUID) bool {
	return a.UserUUID == userUUID
}

type contextKey string

const actorKey contextKey = "actor"

// With returns a copy of ctx carrying a.
func With(ctx context.Context, a *Actor) context.Context {
	return context.WithValue(ctx, actorKey, a)
}

// From returns the Actor stored in ctx by middleware.Guard.
func From(ctx context.Context) (*Actor, bool) {
	a, ok := ctx.Value(actorKey).(*Actor)
	
	return a, ok && a != nil
}

// RequireSelfOrPermission checks that the actor is userUUID or holds permission.
func RequireSelfOrPermission(ctx context.Context, userUUID uuid.UUID, permission string) error {
	a, ok := From(ctx)
	if !ok || (!a.Is(userUUID) && !a.Has(permission)) {
		return ErrForbidden
	}

	return nil
}

// Covers reports whether held contains every code in codes.
func Covers(held, codes []string) bool {
	for _, code := range codes {
		if !slices.Contains(held, code) {
			return false
		}
	}

	return true
}

// PermissionReader reads a user's permission codes from the database.
type PermissionReader interface {
	GetUserPermissions(ctx context.Context, userID int64) ([]string, error)
}

// TargetPermissionReader reads permissions for both actor and target user in one query.
type TargetPermissionReader interface {
	GetActorAndTargetPermissions(ctx context.Context, actorID, targetID int64) (actor, target []string, err error)
}

// Reload fetches fresh permissions from DB and verifies the actor still holds permission.
func Reload(ctx context.Context, r PermissionReader, permission string) ([]string, error) {
	a, ok := From(ctx)
	if !ok {
		return nil, ErrForbidden
	}

	held, err := r.GetUserPermissions(ctx, a.UserID)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(held, permission) {
		return nil, ErrForbidden
	}

	return held, nil
}

// RequireManage ensures the actor holds permission and all permissions of targetID (cannot manage stronger users).
func RequireManage(ctx context.Context, r TargetPermissionReader, targetID int64, permission string) ([]string, error) {
	a, ok := From(ctx)
	if !ok {
		return nil, ErrForbidden
	}

	held, target, err := r.GetActorAndTargetPermissions(ctx, a.UserID, targetID)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(held, permission) {
		return nil, ErrForbidden
	}

	if !Covers(held, target) {
		return nil, ErrCannotManageStrongerUser
	}

	return held, nil
}
