package commands

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jun-develop/junkit/console"

	"jungo/internal/database/primary"
)

// HealthCheckCommand pings the database and verifies the schema is ready.
//
// Usage:
//
// task console CMD="health:check"
type HealthCheckCommand struct {
	db *primary.DB
}

// NewHealthCheckCommand creates a HealthCheckCommand.
func NewHealthCheckCommand(db *primary.DB) *HealthCheckCommand {
	return &HealthCheckCommand{db: db}
}

// Signature implements console.Command.
func (c *HealthCheckCommand) Signature() string {
	return "health:check"
}

// Run implements console.Command.
func (c *HealthCheckCommand) Run(ctx context.Context, _ []string) error {
	if err := c.db.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}

	var dummy int
	err := c.db.Executor(ctx).QueryRow(ctx, "SELECT 1 FROM users LIMIT 1").Scan(&dummy)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("users table not ready: %w", err)
	}

	console.Success("Database reachable and schema ready")

	return nil
}
