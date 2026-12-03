package primary

import (
	"context"
	"embed"

	"github.com/jun-develop/junkit/database/migrate"
)

// migrationsFS embeds SQL migration files into the binary.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

// functionsFS embeds idempotent SQL function files (CREATE OR REPLACE).
//
//go:embed functions/*.sql
var functionsFS embed.FS

// Migrator returns the migrator configured for the primary database.
//
// Usage:
//
//	migrator := db.Migrator()
func (d *DB) Migrator() *migrate.Migrator {
	return migrate.New(d.DB, migrationsFS, migrate.WithFunctionsFS(functionsFS))
}

// Migrate applies pending migrations (limited by steps if > 0) and updates SQL functions.
//
// Usage:
//
//	applied, err := db.Migrate(ctx)
//	applied, err := db.Migrate(ctx, 1) // apply 1 step
func (d *DB) Migrate(ctx context.Context, steps ...int) ([]string, error) {
	return d.Migrator().Migrate(ctx, steps...)
}

// Rollback reverts the last batch when rollbackBatch is true, or the last N steps (default 1).
//
// Usage:
//
//	reverted, err := db.Rollback(ctx, 0, true)  // last batch
//	reverted, err := db.Rollback(ctx, 1, false) // 1 step
func (d *DB) Rollback(ctx context.Context, steps int, rollbackBatch bool) ([]string, error) {
	return d.Migrator().Rollback(ctx, steps, rollbackBatch)
}

// Status returns all migrations and their execution status.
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
