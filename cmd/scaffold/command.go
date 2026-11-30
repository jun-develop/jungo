package main

import (
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/jun-develop/junkit/console"
	"github.com/jun-develop/junkit/scaffold"
)

const (
	consolePkg    = "jungo/internal/console"
	globalCmdDir  = "internal/console/commands"
	globalCmdFile = globalCmdDir + "/module.go"
	commandMarker = "// COMMANDS"
)

// runCommandScaffold generates and registers a CLI command (global or feature-scoped).
func runCommandScaffold(name, signature, featureName string) {
	if name == "" {
		ans, err := console.Prompt("What is the command name? (snake_case, e.g. sync_orders)", "")
		if err != nil || strings.TrimSpace(ans) == "" {
			console.Fatalf("command name is required. Usage: task command NAME=<name> SIGNATURE=<cli:signature>")
		}
		name = strings.TrimSpace(ans)
	}

	if !commandNamePattern.MatchString(name) || token.IsKeyword(name) {
		console.Fatalf("invalid command name %q: must be snake_case (lowercase letters, digits, underscores; must start with a letter) and not a Go keyword", name)
	}

	if signature == "" {
		defSig := strings.ReplaceAll(name, "_", ":")
		ans, _ := console.Prompt("CLI command signature", defSig)
		signature = strings.TrimSpace(ans)
		if signature == "" {
			signature = defSig
		}
	}

	pascal := scaffold.NewFeatureData(name, moduleName, "").Pascal

	if featureName == "" {
		runGlobalCommand(name, pascal, signature)
		return
	}

	runFeatureCommand(featureName, name, pascal, signature)
}

// runGlobalCommand creates and registers a global CLI command.
func runGlobalCommand(name, pascal, signature string) {
	filePath := filepath.Join(globalCmdDir, name+"_command.go")
	cfg := scaffold.CommandOptions{
		Pascal:     pascal,
		Signature:  signature,
		Package:    "commands",
		Template:   commandStubTmpl,
		FilePath:   filePath,
		ModuleFile: globalCmdFile,
		Marker:     commandMarker,
	}

	if err := scaffold.GenerateCommand(cfg); err != nil {
		console.Fatalf("generate command %q: %v", name, err)
	}

	console.Success("Command %q generated successfully!", signature)
	console.Box("GENERATED CLI COMMAND", []string{
		fmt.Sprintf("Signature : %s", signature),
		fmt.Sprintf("File      : %s", filePath),
		fmt.Sprintf("Registered: %s", globalCmdFile),
	})
	fmt.Println()
	fmt.Printf("Run it with:\n")
	fmt.Printf("  task console CMD=%q\n\n", signature)
}

// runFeatureCommand creates and registers a feature-scoped CLI command.
func runFeatureCommand(featureName, name, pascal, signature string) {
	featureDir := filepath.Join(featuresDir, featureName)
	if _, err := os.Stat(featureDir); err != nil {
		console.Fatalf("feature %q not found at %s — scaffold it first with: task feature NAME=%s", featureName, featureDir, featureName)
	}

	filePath := filepath.Join(featureDir, "command", name+"_command.go")
	moduleFile := filepath.Join(featureDir, "module.go")
	commandImport := fmt.Sprintf("%s/internal/features/%s/command", moduleName, featureName)

	cfg := scaffold.CommandOptions{
		Pascal:            pascal,
		Signature:         signature,
		Package:           "command",
		Template:          commandStubTmpl,
		FilePath:          filePath,
		ModuleFile:        moduleFile,
		Marker:            commandMarker,
		Imports:           []string{consolePkg, commandImport},
		Module:            moduleName,
		ConstructorPrefix: "command.",
	}

	if err := scaffold.GenerateCommand(cfg); err != nil {
		console.Fatalf("generate command %q: %v", name, err)
	}

	console.Success("Command %q generated in feature %q!", signature, featureName)
	console.Box("GENERATED CLI COMMAND", []string{
		fmt.Sprintf("Feature   : %s", featureName),
		fmt.Sprintf("Signature : %s", signature),
		fmt.Sprintf("File      : %s", filePath),
		fmt.Sprintf("Registered: %s", moduleFile),
	})
	fmt.Println()
	fmt.Printf("Run it with:\n")
	fmt.Printf("  task console CMD=%q\n\n", signature)
}

const commandStubTmpl = `package {{.Package}}

import (
	"context"
	"fmt"

	"github.com/jun-develop/junkit/console"
)

// {{.Pascal}}Command implements the "{{.Signature}}" CLI command.
//
// Usage:
//
//	task console CMD="{{.Signature}}"
type {{.Pascal}}Command struct{}

// New{{.Pascal}}Command creates a {{.Pascal}}Command.
func New{{.Pascal}}Command() *{{.Pascal}}Command {
	return &{{.Pascal}}Command{}
}

// Signature implements console.Command.
func (c *{{.Pascal}}Command) Signature() string {
	return "{{.Signature}}"
}

// Run implements console.Command.
func (c *{{.Pascal}}Command) Run(ctx context.Context, args []string) error {
	console.Infof("Running {{.Signature}}...")
	// TODO: implement command logic

	console.Successf("{{.Signature}} finished successfully")
	return nil
}
`
