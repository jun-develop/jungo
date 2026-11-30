package commands

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/jun-develop/junkit/console"
	"github.com/jun-develop/junkit/database/migrate"

	"jungo/internal/database/primary"
)

// MigrateCommand handles database migrations with subcommands: up, rollback, status, refresh, reset, create.
//
// Usage:
//
//	task console CMD="db:migrate"
//	task console CMD="db:migrate rollback"
//	task console CMD="db:migrate rollback 1"
//	task console CMD="db:migrate status"
//	task console CMD="db:migrate refresh"
//	task console CMD="db:migrate create add_users_table"
type MigrateCommand struct {
	db *primary.DB
}

// NewMigrateCommand creates a MigrateCommand.
func NewMigrateCommand(db *primary.DB) *MigrateCommand {
	return &MigrateCommand{db: db}
}

// Signature implements console.Command.
func (c *MigrateCommand) Signature() string {
	return "db:migrate"
}

// Run implements console.Command.
func (c *MigrateCommand) Run(ctx context.Context, args []string) error {
	subcommand := "up"
	if len(args) > 0 {
		subcommand = strings.ToLower(args[0])
	}

	switch subcommand {
	case "up":
		return c.runUp(ctx, args[1:])
	case "rollback", "down":
		return c.runRollback(ctx, args[1:])
	case "status":
		return c.runStatus(ctx)
	case "refresh":
		return c.runRefresh(ctx)
	case "reset":
		return c.runReset(ctx)
	case "create", "make":
		return c.runCreate(args[1:])
	default:
		c.printUsage(subcommand)
		return fmt.Errorf("unknown migrate subcommand %q", subcommand)
	}
}

func (c *MigrateCommand) runUp(ctx context.Context, args []string) error {
	var steps []int
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err == nil && n > 0 {
			steps = append(steps, n)
		}
	}

	applied, err := c.db.Migrate(ctx, steps...)
	for _, file := range applied {
		console.Successf("Applied %s", file)
	}

	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	if len(applied) == 0 {
		console.Infof("Nothing to migrate. Database is already up to date.")
	} else {
		console.Successf("Database migrated successfully (%d files applied).", len(applied))
	}

	return nil
}

func (c *MigrateCommand) runRollback(ctx context.Context, args []string) error {
	rollbackBatch := true
	step := 1

	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err == nil && n > 0 {
			step = n
			rollbackBatch = false
		}
	}

	rolledBack, err := c.db.Rollback(ctx, step, rollbackBatch)
	for _, file := range rolledBack {
		console.Warnf("Rolled back %s", file)
	}

	if err != nil {
		return fmt.Errorf("rollback: %w", err)
	}

	if len(rolledBack) == 0 {
		console.Infof("No migrations found to rollback.")
	} else {
		console.Successf("Rollback completed successfully (%d migrations reverted).", len(rolledBack))
	}

	return nil
}

func (c *MigrateCommand) runStatus(ctx context.Context) error {
	records, err := c.db.Status(ctx)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}

	if len(records) == 0 {
		console.Infof("No migration files found.")
		return nil
	}

	appliedCount := 0
	pendingCount := 0
	lines := make([]string, 0, len(records)+3)

	for _, r := range records {
		if r.Status == "Applied" {
			appliedCount++
			appliedAtStr := ""
			if r.AppliedAt != nil {
				appliedAtStr = r.AppliedAt.Local().Format("2006-01-02 15:04:05")
			}
			lines = append(lines, fmt.Sprintf("  \x1b[32m[Applied]\x1b[0m %-36s (Batch: %d, At: %s)", r.Name, r.Batch, appliedAtStr))
		} else {
			pendingCount++
			lines = append(lines, fmt.Sprintf("  \x1b[33m[Pending]\x1b[0m %-36s", r.Name))
		}
	}

	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("Total: %d migrations (%d applied, %d pending)", len(records), appliedCount, pendingCount))

	console.Box("DATABASE MIGRATION STATUS", lines)

	return nil
}

func (c *MigrateCommand) runRefresh(ctx context.Context) error {
	confirmed, err := console.Confirm("Are you sure you want to refresh the database? This rolls back all migrations and re-runs them from scratch", false)
	if err != nil || !confirmed {
		console.Infof("Refresh cancelled.")
		return nil
	}

	console.Infof("Resetting database...")
	applied, err := c.db.Refresh(ctx)
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}

	for _, file := range applied {
		console.Successf("Applied %s", file)
	}

	console.Successf("Database refreshed and re-migrated successfully (%d files applied).", len(applied))
	return nil
}

func (c *MigrateCommand) runReset(ctx context.Context) error {
	confirmed, err := console.Confirm("Are you sure you want to rollback ALL migrations?", false)
	if err != nil || !confirmed {
		console.Infof("Reset cancelled.")
		return nil
	}

	rolledBack, err := c.db.Reset(ctx)
	if err != nil {
		return fmt.Errorf("reset: %w", err)
	}

	for _, file := range rolledBack {
		console.Warnf("Rolled back %s", file)
	}

	console.Successf("Database reset completed (%d migrations reverted).", len(rolledBack))
	return nil
}

func (c *MigrateCommand) runCreate(args []string) error {
	var name string
	if len(args) > 0 {
		name = args[0]
	} else {
		input, err := console.Prompt("Migration name (e.g. create_orders_table)", "")
		if err != nil {
			return err
		}
		name = input
	}

	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("migration name cannot be empty")
	}

	upPath, downPath, err := migrate.Create("internal/database/primary/migrations", name)
	if err != nil {
		return fmt.Errorf("create migration: %w", err)
	}

	console.Box("MIGRATION CREATED", []string{
		fmt.Sprintf("Up:   %s", upPath),
		fmt.Sprintf("Down: %s", downPath),
		"",
		"Next step: Edit the SQL files, then run 'task migrate-up'",
	})

	return nil
}

func (c *MigrateCommand) printUsage(unknown string) {
	console.Error("Unknown migrate subcommand %q.", unknown)
	fmt.Println()
	fmt.Println("Available subcommands:")
	fmt.Println("  db:migrate                     Apply all pending migrations in a new batch")
	fmt.Println("  db:migrate up [step]           Apply pending migrations (optional step limit)")
	fmt.Println("  db:migrate rollback [step]     Roll back last batch (or last [step] migrations)")
	fmt.Println("  db:migrate status              Show detailed status of all migrations")
	fmt.Println("  db:migrate refresh             Roll back all migrations and re-apply from scratch")
	fmt.Println("  db:migrate reset               Roll back all migrations without re-applying")
	fmt.Println("  db:migrate create <name>       Create a new .up.sql and .down.sql migration pair")
	fmt.Println()
}
