// Command scaffold generates or removes feature modules and CLI commands.
//
// Usage:
//
//	task feature [NAME=product]
//	task feature-remove [NAME=product]
//	task command [NAME=sync_orders] [SIGNATURE=order:sync]
//	task command [NAME=send_digest] [SIGNATURE=user:send-digest] [FEATURE=user]
package main

import (
	"flag"
	"fmt"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jun-develop/junkit/console"
	"github.com/jun-develop/junkit/scaffold"
)

const (
	moduleName    = "jungo"
	featuresDir   = "internal/features"
	fxFile        = "internal/app/fx.go"
	featureMarker = "// FEATURES"
	migrationsDir = "internal/database/primary/migrations"
	queriesDir    = "internal/database/primary/queries"
	sqlcDir       = "internal/database/primary/sqlc"
)

// featureNamePattern keeps a feature name a valid package name whose permission codes
// ("<plural>:read") pass chk_permissions_code_format, which allows no digits.
var featureNamePattern = regexp.MustCompile(`^[a-z][a-z_]*$`)

// commandNamePattern keeps a command name a valid file and identifier part.
var commandNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func main() {
	kind := flag.String("type", "feature", "\"feature\" or \"command\"")
	name := flag.String("name", "", "Name in snake_case (optional in interactive mode)")
	mode := flag.String("mode", "create", "\"create\" or \"remove\" (feature only)")
	table := flag.String("table", "", "Override the generated table name (feature only, default: \"<name>s\")")
	signature := flag.String("signature", "", "CLI signature, e.g. \"order:sync\" (command only)")
	feature := flag.String("feature", "", "Attach the command to this existing feature instead of internal/console/commands (command only)")
	flag.Parse()

	switch *kind {
	case "feature":
		runFeatureScaffold(*name, *mode, *table)
	case "command":
		runCommandScaffold(*name, *signature, *feature)
	default:
		console.Fatalf("unknown -type %q: use \"feature\" or \"command\"", *kind)
	}
}

// runFeatureScaffold validates the feature name and dispatches to create or remove.
func runFeatureScaffold(name, mode, table string) {
	if name == "" {
		promptMsg := "What is the feature name? (snake_case, e.g. product, order)"
		if mode == "remove" {
			promptMsg = "Feature name to remove (e.g. product)"
		}
		ans, err := console.Prompt(promptMsg, "")
		if err != nil || strings.TrimSpace(ans) == "" {
			console.Fatalf("feature name is required. Usage: task feature NAME=<feature_name>")
		}
		name = strings.TrimSpace(ans)
	}

	if !featureNamePattern.MatchString(name) || token.IsKeyword(name) {
		console.Fatalf("invalid feature name %q: must be snake_case (lowercase letters and underscores, starting with a letter) and not a Go keyword", name)
	}

	data := scaffold.NewFeatureData(name, moduleName, table)
	importPath := fmt.Sprintf("%s/internal/features/%s", moduleName, data.Name)
	moduleLine := fmt.Sprintf("%s.Module,", data.Name)

	switch mode {
	case "create":
		runCreate(data, importPath, moduleLine)
	case "remove":
		runRemove(data, importPath, moduleLine)
	default:
		console.Fatalf("unknown mode %q: use \"create\" or \"remove\"", mode)
	}
}

// runCreate generates a feature and registers its module in fx.go.
// Flow:
// 1. Calculate next migration sequence
// 2. Generate feature files
// 3. Insert the module registration block into fx.go
// 4. Format the code
// 5. Print success message
func runCreate(data scaffold.FeatureData, importPath, moduleLine string) {
	featureDir := filepath.Join(featuresDir, data.Name)

	seq, err := scaffold.NextMigrationSeq(migrationsDir)
	if err != nil {
		console.Fatalf("compute next migration sequence: %v", err)
	}

	console.Info("Generating feature %q (table %q, migration %s)...", data.Name, data.Table, seq)

	cfg := scaffold.GenerateOptions{
		Data:       data,
		Files:      featureFiles(data, seq),
		FxFile:     fxFile,
		ImportPath: importPath,
		Marker:     featureMarker,
		ModuleLine: moduleLine,
	}

	if err := scaffold.GenerateFeature(cfg); err != nil {
		console.Fatalf("generate feature %q: %v", data.Name, err)
	}

	console.Success("Feature %q generated successfully!", data.Name)
	console.Box("GENERATED ASSETS", []string{
		fmt.Sprintf("Feature Dir : %s", featureDir),
		fmt.Sprintf("Table       : %s", data.Table),
		fmt.Sprintf("Migration   : %s_%s.up.sql", seq, data.Table),
		fmt.Sprintf("Queries     : %s/%s.sql", queriesDir, data.Name),
		fmt.Sprintf("Registered  : %s", fxFile),
	})

	fmt.Println()
	fmt.Printf("Next steps:\n")
	fmt.Printf("  1. task sqlc         › Generate repository code (internal/database/primary/sqlc/%s.sql.go)\n", data.Name)
	fmt.Printf("  2. task migrate-up   › Create the %s table and %s:* permissions\n", data.Table, data.Plural)
	fmt.Printf("  3. task test         › Run test suite (go test ./internal/features/%s/...)\n\n", data.Name)
}

// runRemove deletes a feature's files and unregisters its module from fx.go.
// Flow:
// 1. Remove feature files
// 2. Remove the module registration block from fx.go
// 3. Format the code
// 4. Print success message
func runRemove(data scaffold.FeatureData, importPath, moduleLine string) {
	featureDir := filepath.Join(featuresDir, data.Name)

	console.Warn("You are about to permanently delete feature %q and all its files (%s).", data.Name, featureDir)
	confirm, err := console.Confirm("Are you sure you want to proceed?", false)
	if err != nil || !confirm {
		console.Info("Feature removal cancelled. No files were modified.")
		return
	}

	cfg := scaffold.RemoveOptions{
		Dirs: []string{featureDir},
		ExtraFiles: []string{
			filepath.Join(sqlcDir, data.Name+".sql.go"),
			filepath.Join(queriesDir, data.Name+".sql"),
		},
		FxFile:     fxFile,
		ImportPath: importPath,
		ModuleLine: moduleLine,
	}

	if err := scaffold.Remove(cfg); err != nil {
		console.Fatalf("remove feature %q: %v", data.Name, err)
	}

	upFiles, _ := filepath.Glob(filepath.Join(migrationsDir, "*_"+data.Table+".up.sql"))
	downFiles, _ := filepath.Glob(filepath.Join(migrationsDir, "*_"+data.Table+".down.sql"))
	migrationFiles := append(upFiles, downFiles...)
	if len(migrationFiles) == 0 {
		migrationFiles = []string{
			filepath.Join(migrationsDir, "NNNNNN_"+data.Table+".up.sql"),
			filepath.Join(migrationsDir, "NNNNNN_"+data.Table+".down.sql"),
		}
	}

	console.Success("Feature %q removed from %s", data.Name, fxFile)
	console.Box("REMAINING DATABASE CLEANUP", []string{
		"1. task migrate-down  › Roll back the migration to drop the table",
		fmt.Sprintf("2. rm %s", strings.Join(migrationFiles, " ")),
		"3. task sqlc          › Regenerate models to remove struct",
	})
	fmt.Println()
}
