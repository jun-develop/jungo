package adapter

import (
	"context"

	"github.com/google/uuid"

	authdomain "jungo/internal/features/auth/domain"
)

// SessionRevokerAdapter implements userdomain.SessionRevoker via auth's repository and cache (avoids Fx cycle with AuthService).
type SessionRevokerAdapter struct {
	repo  authdomain.AuthRepository
	cache authdomain.SessionCache
}

// NewSessionRevokerAdapter creates a SessionRevokerAdapter.
func NewSessionRevokerAdapter(repo authdomain.AuthRepository, cache authdomain.SessionCache) *SessionRevokerAdapter {
	return &SessionRevokerAdapter{repo: repo, cache: cache}
}

// RevokeUserSessions implements userdomain.SessionRevoker.
func (a *SessionRevokerAdapter) RevokeUserSessions(ctx context.Context, userUUID uuid.UUID) error {
	_, err := a.repo.RevokeAllForUser(ctx, userUUID, authdomain.RevokedReasonUserDisabled)
	return err
}

// InvalidateUserSessions implements userdomain.SessionRevoker.
func (a *SessionRevokerAdapter) InvalidateUserSessions(ctx context.Context, userUUID uuid.UUID) {
	a.cache.InvalidateUser(ctx, userUUID)
}
