package service

import (
	"context"

	"github.com/google/uuid"

	"github.com/jun-develop/junkit/tracer"

	"jungo/internal/common/auditlog"
	"jungo/internal/features/auth/domain"
)

// LogoutOthers ends every session of the identity's user but the one it belongs to.
func (s *AuthService) LogoutOthers(ctx context.Context, identity *domain.Identity) error {
	families, err := s.repo.RevokeOtherSessions(ctx, identity.UserID, identity.FamilyUUID, domain.RevokedReasonLogout)
	if err != nil {
		return err
	}

	s.cache.InvalidateFamilies(ctx, families...)

	return nil
}

// RevokeSession revokes one active session owned by the caller, or returns ErrSessionNotFound.
func (s *AuthService) RevokeSession(ctx context.Context, identity *domain.Identity, familyUUID uuid.UUID) error {
	if err := s.repo.RevokeUserSession(ctx, identity.UserID, familyUUID, domain.RevokedReasonLogout); err != nil {
		return err
	}

	s.cache.InvalidateFamilies(ctx, familyUUID)

	return nil
}

// ChangePassword verifies the current password, saves the new hash, and revokes all other sessions.
//
// Flow: check length -> reserve attempt -> verify current -> [save hash -> revoke other sessions -> audit] (tx) -> drop cached sessions
func (s *AuthService) ChangePassword(ctx context.Context, identity *domain.Identity, input domain.ChangePasswordInput) error {
	if len(input.NewPassword) > maxPasswordBytes {
		return domain.ErrPasswordTooLong
	}

	ip := input.Metadata.IPAddress
	if _, err := s.guard.Attempt(ctx, ip); err != nil {
		return err
	}

	creds, err := s.users.GetCredentialsByEmail(ctx, identity.Email)
	if err != nil {
		return err
	}

	stop := tracer.Span(ctx, "Bcrypt Compare")
	valid, err := s.hasher.Compare(ctx, creds.PasswordHash, input.CurrentPassword)
	stop()
	if err != nil {
		return err
	}

	if !valid {
		s.guard.RecordFailure(ctx, ip)
		return domain.ErrInvalidCurrentPassword
	}

	s.guard.RecordSuccess(ctx, ip)

	if input.NewPassword == input.CurrentPassword {
		return domain.ErrNewPasswordSameAsCurrent
	}

	stop = tracer.Span(ctx, "Bcrypt Hashing")
	hash, err := s.hasher.Hash(ctx, input.NewPassword)
	stop()
	if err != nil {
		return err
	}

	var families []uuid.UUID
	err = s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		if err := s.users.SetPasswordHash(ctx, creds.UserID, hash); err != nil {
			return err
		}

		if families, err = s.repo.RevokeOtherSessions(ctx, creds.UserID, identity.FamilyUUID, domain.RevokedReasonPasswordChange); err != nil {
			return err
		}

		return s.audit.Record(ctx, auditlog.Entry{Action: domain.ActionChangePassword, EntityType: "users", EntityID: creds.UserUUID.String()})
	})
	if err != nil {
		return err
	}

	s.cache.InvalidateFamilies(ctx, families...)

	return nil
}
