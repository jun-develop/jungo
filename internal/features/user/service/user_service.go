package service

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"go.uber.org/fx"
	"go.uber.org/zap"

	"github.com/jun-develop/junkit/security"
	"github.com/jun-develop/junkit/storage"
	"github.com/jun-develop/junkit/tracer"

	"jungo/internal/common/actor"
	"jungo/internal/common/auditlog"
	"jungo/internal/features/user/domain"
)

// UserServiceParams defines dependencies for UserService.
type UserServiceParams struct {
	fx.In

	Repo        domain.UserRepository
	Permissions actor.TargetPermissionReader
	Storage     storage.Service
	Hasher      security.PasswordHasher
	Sessions    domain.SessionRevoker
	Audit       auditlog.Recorder
	Logger      *zap.Logger
}

// UserService implements domain.UserService and domain.CredentialStore.
type UserService struct {
	repo        domain.UserRepository
	permissions actor.TargetPermissionReader
	storage     storage.Service
	hasher      security.PasswordHasher
	sessions    domain.SessionRevoker
	audit       auditlog.Recorder
	logger      *zap.Logger
}

// NewUserService creates a UserService.
func NewUserService(p UserServiceParams) *UserService {
	return &UserService{
		repo:        p.Repo,
		permissions: p.Permissions,
		storage:     p.Storage,
		hasher:      p.Hasher,
		sessions:    p.Sessions,
		audit:       p.Audit,
		logger:      p.Logger,
	}
}

// CreateUser creates a new user with a hashed password and records an audit entry.
//
// Flow: normalize email -> hash password -> create + audit (tx)
func (s *UserService) CreateUser(ctx context.Context, input domain.CreateUserInput) (*domain.User, error) {
	input.Email = domain.NormalizeEmail(input.Email)

	stop := tracer.Span(ctx, "Bcrypt Hashing")
	passwordHash, err := s.hasher.Hash(ctx, input.Password)
	stop()
	if err != nil {
		if errors.Is(err, security.ErrPasswordTooLong) {
			return nil, domain.ErrPasswordTooLong
		}

		return nil, err
	}

	var user *domain.User
	err = s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		if user, err = s.repo.Create(ctx, input, passwordHash); err != nil {
			return err
		}

		return s.recordAudit(ctx, auditlog.ActionCreate, user.UUID, nil, auditFields(user))
	})

	if err != nil {
		return nil, err
	}

	return user, nil
}

// GetUser returns a user to themself or a users:read holder, or ErrUserNotFound to hide existence.
func (s *UserService) GetUser(ctx context.Context, uid uuid.UUID) (*domain.User, error) {
	if err := actor.RequireSelfOrPermission(ctx, uid, domain.UsersRead); err != nil {
		return nil, domain.ErrUserNotFound
	}

	return s.repo.GetByUUID(ctx, uid)
}

// GetCredentialsByEmail implements domain.CredentialStore.
func (s *UserService) GetCredentialsByEmail(ctx context.Context, email string) (*domain.Credentials, error) {
	return s.repo.GetCredentialsByEmail(ctx, domain.NormalizeEmail(email))
}

// SetPasswordHash implements domain.CredentialStore (caller verifies authorization).
func (s *UserService) SetPasswordHash(ctx context.Context, userID int64, passwordHash string) error {
	return s.repo.UpdatePassword(ctx, userID, passwordHash)
}

// ListUsers returns a paginated list of users.
func (s *UserService) ListUsers(ctx context.Context, filter domain.UserListFilter) ([]*domain.User, int64, error) {
	return s.repo.List(ctx, filter)
}

// UpdateUser updates a user (forbids self status change; revokes sessions if deactivated).
//
// Flow: authorize + lock + update + audit + revoke sessions if inactive (tx) -> drop cached sessions
func (s *UserService) UpdateUser(ctx context.Context, uid uuid.UUID, input domain.UpdateUserInput) (*domain.User, error) {
	var user *domain.User
	err := s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		self, err := s.authorize(ctx, uid, domain.UsersUpdate)
		if err != nil {
			return err
		}

		if self && input.Status != nil {
			return domain.ErrCannotChangeOwnStatus
		}

		if _, err := s.repo.LockByUUID(ctx, uid); err != nil {
			return err
		}

		before, err := s.repo.GetByUUID(ctx, uid)
		if err != nil {
			return err
		}

		if user, err = s.repo.Update(ctx, uid, input); err != nil {
			return err
		}

		if err := s.recordAudit(ctx, auditlog.ActionUpdate, uid, auditFields(before), auditFields(user)); err != nil {
			return err
		}

		if user.IsActive() {
			return nil
		}

		return s.sessions.RevokeUserSessions(ctx, uid)
	})
	if err != nil {
		return nil, err
	}

	s.sessions.InvalidateUserSessions(ctx, uid)

	return user, nil
}

// DeleteUser soft-deletes another user (forbids self-delete), revokes sessions, and removes their avatar.
//
// Flow: authorize + get user + soft-delete + audit + revoke sessions (tx) -> drop cached sessions -> delete avatar file
func (s *UserService) DeleteUser(ctx context.Context, uid uuid.UUID) error {
	var user *domain.User
	err := s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		self, err := s.authorize(ctx, uid, domain.UsersDelete)
		if err != nil {
			return err
		}

		if self {
			return domain.ErrCannotDeleteSelf
		}

		if user, err = s.repo.GetByUUID(ctx, uid); err != nil {
			return err
		}

		if err := s.repo.Delete(ctx, uid); err != nil {
			return err
		}

		if err := s.recordAudit(ctx, auditlog.ActionDelete, uid, auditFields(user), nil); err != nil {
			return err
		}

		return s.sessions.RevokeUserSessions(ctx, uid)
	})
	if err != nil {
		return err
	}

	s.sessions.InvalidateUserSessions(ctx, uid)

	if hasAvatar(user) {
		s.deleteFile(ctx, *user.AvatarURL)
	}

	return nil
}

// UploadAvatar uploads a new avatar, updates the user under lock, and deletes the replaced file.
//
// Flow: authorize -> upload file -> authorize + lock + read old avatar + update + audit (tx) -> drop cached sessions -> delete old file
func (s *UserService) UploadAvatar(ctx context.Context, uid uuid.UUID, file domain.AvatarFile) (*domain.User, error) {
	if _, err := s.authorize(ctx, uid, domain.UsersUpdate); err != nil {
		return nil, err
	}

	stop := tracer.Span(ctx, "Upload Avatar to Storage")
	newURL, err := s.storage.UploadFile(ctx, file.Reader, file.Filename)
	stop()
	if err != nil {
		return nil, domain.ErrInvalidAvatarFile
	}

	var previous, updated *domain.User
	err = s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		var err error
		if previous, err = s.lockForUpdate(ctx, uid); err != nil {
			return err
		}

		if updated, err = s.repo.Update(ctx, uid, domain.UpdateUserInput{AvatarURL: &newURL}); err != nil {
			return err
		}

		return s.recordAudit(ctx, auditlog.ActionUpdate, uid, avatarField(previous), avatarField(updated))
	})
	if err != nil {
		s.deleteFile(ctx, newURL)
		return nil, err
	}

	s.sessions.InvalidateUserSessions(ctx, uid)

	if hasAvatar(previous) {
		s.deleteFile(ctx, *previous.AvatarURL)
	}

	return updated, nil
}

// DeleteAvatar clears the user's avatar URL and deletes the stored file.
//
// Flow: authorize + lock + read avatar + clear it + audit (tx) -> drop cached sessions -> delete file
func (s *UserService) DeleteAvatar(ctx context.Context, uid uuid.UUID) (*domain.User, error) {
	var previous, updated *domain.User
	err := s.repo.WithTransaction(ctx, func(ctx context.Context) error {
		var err error
		if previous, err = s.lockForUpdate(ctx, uid); err != nil {
			return err
		}

		if !hasAvatar(previous) {
			return nil
		}

		empty := ""
		if updated, err = s.repo.Update(ctx, uid, domain.UpdateUserInput{AvatarURL: &empty}); err != nil {
			return err
		}

		return s.recordAudit(ctx, auditlog.ActionUpdate, uid, avatarField(previous), avatarField(updated))
	})
	if err != nil {
		return nil, err
	}

	if !hasAvatar(previous) {
		return previous, nil
	}

	s.sessions.InvalidateUserSessions(ctx, uid)
	s.deleteFile(ctx, *previous.AvatarURL)

	return updated, nil
}

// lockForUpdate authorizes users:update, locks the user's row in the transaction, and returns the user.
func (s *UserService) lockForUpdate(ctx context.Context, uid uuid.UUID) (*domain.User, error) {
	if _, err := s.authorize(ctx, uid, domain.UsersUpdate); err != nil {
		return nil, err
	}

	if _, err := s.repo.LockByUUID(ctx, uid); err != nil {
		return nil, err
	}

	return s.repo.GetByUUID(ctx, uid)
}

// authorize checks whether the actor may act on uid (self, or holds permission and outranks target).
func (s *UserService) authorize(ctx context.Context, uid uuid.UUID, permission string) (bool, error) {
	a, ok := actor.From(ctx)
	if !ok {
		return false, domain.ErrUserNotFound
	}

	if a.Is(uid) {
		return true, nil
	}

	if !a.Has(permission) {
		return false, domain.ErrUserNotFound
	}

	// The lock is its own statement: a statement reading the permissions after it then sees role
	// changes committed while it waited, which one combined statement's snapshot would miss.
	targetID, err := s.repo.LockByUUID(ctx, uid)
	if err != nil {
		return false, err
	}

	if _, err := actor.RequireManage(ctx, s.permissions, targetID, permission); err != nil {
		return false, err
	}

	return false, nil
}

// hasAvatar checks if the user has an avatar URL.
func hasAvatar(user *domain.User) bool {
	return user.AvatarURL != nil && *user.AvatarURL != ""
}

// deleteFile removes a stored file best-effort, logging errors instead of failing the caller.
func (s *UserService) deleteFile(ctx context.Context, fileURL string) {
	if err := s.storage.DeleteFile(ctx, fileURL); err != nil {
		s.logger.Error("user: delete stored file failed", zap.String("file_url", fileURL), zap.Error(err))
	}
}

// recordAudit writes a user audit entry inside the caller's transaction.
func (s *UserService) recordAudit(ctx context.Context, action string, uid uuid.UUID, before, after map[string]any) error {
	return s.audit.Record(ctx, auditlog.Entry{
		Action:     action,
		EntityType: "users",
		EntityID:   uid.String(),
		Before:     before,
		After:      after,
	})
}

// avatarField returns the user's avatar as the audit log records it.
func avatarField(u *domain.User) map[string]any {
	return map[string]any{"avatar_url": u.AvatarURL}
}

// auditFields returns the user's auditable fields by column name (with status as its API name).
func auditFields(u *domain.User) map[string]any {
	return map[string]any{
		"email":        u.Email,
		"first_name":   u.FirstName,
		"last_name":    u.LastName,
		"phone_number": u.PhoneNumber,
		"avatar_url":   u.AvatarURL,
		"status":       domain.UserStatusName(u.Status),
	}
}
