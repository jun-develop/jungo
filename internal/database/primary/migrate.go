package primary

import (
	"context"
	"embed"

	"github.com/jun-develop/junkit/database/migrate"
)

// migrationsFS holds the schema the binary was built with, so production migrates without the
// migrate CLI or the source tree.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

// functionsFS holds the idempotent SQL functions (CREATE OR REPLACE).
//
//go:embed functions/*.sql
var functionsFS embed.FS

// Migrator returns the configured Migrator instance for the primary database.
//
// Usage:
//
//	migrator := db.Migrator()
func (d *DB) Migrator() *migrate.Migrator {
	return migrate.New(d.DB, migrationsFS, migrate.WithFunctionsFS(functionsFS))
}

// Migrate applies all pending migrations in a new batch and updates SQL functions.
// If steps is provided and > 0, it applies at most that many migrations.
//
// Usage:
//
//	applied, err := db.Migrate(ctx)
//
// Or apply a specific number of steps:
//
//	applied, err := db.Migrate(ctx, 1)
func (d *DB) Migrate(ctx context.Context, steps ...int) ([]string, error) {
	return d.Migrator().Migrate(ctx, steps...)
}

// Rollback undoes migrations: the last batch if rollbackBatch is true,
// or the last N migrations specified by steps (defaulting to 1).
//
// Usage:
//
// Roll back the latest batch:
//
//	reverted, err := db.Rollback(ctx, 0, true)
//
// Or roll back specific number of steps:
//
//	reverted, err := db.Rollback(ctx, 1, false)
func (d *DB) Rollback(ctx context.Context, steps int, rollbackBatch bool) ([]string, error) {
	return d.Migrator().Rollback(ctx, steps, rollbackBatch)
}

// Status returns the list of all migrations and their execution status.
//
// Usage:
//
//	records, err := db.Status(ctx)
func (d *DB) Status(ctx context.Context) ([]migrate.Record, error) {
	return d.Migrator().Status(ctx)
}

// Refresh rolls back all applied migrations and re-runs them from scratch.
//
// Usage:
//
//	applied, err := db.Refresh(ctx)
func (d *DB) Refresh(ctx context.Context) ([]string, error) {
	return d.Migrator().Refresh(ctx)
}

// Reset rolls back all applied migrations without re-running them.
//
// Usage:
//
//	reverted, err := db.Reset(ctx)
func (d *DB) Reset(ctx context.Context) ([]string, error) {
	return d.Migrator().Reset(ctx)
}
