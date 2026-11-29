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
		console.Fatalf("command name is required. Usage: make command NAME=<name> SIGNATURE=<cli:signature>")
	}

	if !commandNamePattern.MatchString(name) || token.IsKeyword(name) {
		console.Fatalf("invalid command name %q: must be snake_case (lowercase letters, digits, underscores; must start with a letter) and not a Go keyword", name)
	}

	if signature == "" {
		console.Fatalf("-signature is required, e.g. -signature %q", strings.ReplaceAll(name, "_", ":"))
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

	console.Successf("Command %q generated in %s", signature, filePath)
	console.Infof("Run it with: make console CMD=%q", signature)
}

// runFeatureCommand creates and registers a feature-scoped CLI command.
func runFeatureCommand(featureName, name, pascal, signature string) {
	featureDir := filepath.Join(featuresDir, featureName)
	if _, err := os.Stat(featureDir); err != nil {
		console.Fatalf("feature %q not found at %s — scaffold it first with: make feature NAME=%s", featureName, featureDir, featureName)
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

	console.Successf("Command %q generated in %s", signature, filePath)
	console.Infof("Run it with: make console CMD=%q", signature)
}

const commandStubTmpl = `package {{.Package}}

import (
	"context"

	"github.com/jun-develop/junkit/console"
)

// {{.Pascal}}Command implements console.Command.
//
// Usage:
//
//	make console CMD="{{.Signature}}"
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
	console.Infof("TODO: implement {{.Signature}}")
	return nil
}
`
