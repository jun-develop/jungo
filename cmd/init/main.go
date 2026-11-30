package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jun-develop/junkit/console"
	"github.com/jun-develop/junkit/stringx"
)

// Config holds the parameters gathered during initialization.
type Config struct {
	AppName        string
	DBName         string
	DBUser         string
	DBPassword     string
	APIServerPort  int
	DBPort         int
	Environment    string
	CIProvider     string
	ResetGit       bool
	ResetGitChoice bool
	SetupGitHooks  bool
	NonInteractive bool
	ForceOverwrite bool
}

var ErrSetupCancelled = fmt.Errorf("setup cancelled")

func main() {
	term := console.Default()

	cfg, err := parseFlags()
	if err != nil {
		term.Error("%v", err)
		os.Exit(1)
	}

	if err := runInit(term, cfg); err != nil {
		if err == ErrSetupCancelled {
			os.Exit(0)
		}
		term.Error("%v", err)
		os.Exit(1)
	}
}

func parseFlags() (*Config, error) {
	cfg := &Config{}
	flag.StringVar(&cfg.AppName, "app-name", "", "Application name")
	flag.StringVar(&cfg.DBName, "db-name", "", "Database name")
	flag.StringVar(&cfg.DBUser, "db-user", "", "Database user")
	flag.StringVar(&cfg.DBPassword, "db-password", "", "Database password")
	flag.IntVar(&cfg.APIServerPort, "app-port", 0, "API server host port")
	flag.IntVar(&cfg.DBPort, "db-port", 0, "Database host port")
	flag.StringVar(&cfg.Environment, "env", "", "Environment (development/production)")
	flag.StringVar(&cfg.CIProvider, "ci", "", "Release CI provider (github/gitlab/none)")
	flag.BoolVar(&cfg.ResetGit, "reset-git", false, "Reset Git history")
	flag.BoolVar(&cfg.SetupGitHooks, "git-hooks", true, "Configure Git hooks for conventional commits & pre-push checks")
	flag.BoolVar(&cfg.NonInteractive, "non-interactive", false, "Run without interactive prompts")
	flag.BoolVar(&cfg.ForceOverwrite, "force", false, "Overwrite existing .env file if it exists")

	flag.Parse()
	return cfg, nil
}

// runInit controls the main flow of the initialization wizard.
func runInit(term *console.Terminal, cfg *Config) error {
	// Print welcome banner
	term.Box("JUNGO SETUP WIZARD", []string{
		"Interactive project initialization v0.1.0",
		"Supports macOS, Linux, and Windows natively",
	})
	fmt.Println()

	// Preflight validation
	if err := preflightCheck(term, cfg); err != nil {
		return err
	}

	// Step 1: Environment selection
	if cfg.Environment == "" {
		if cfg.NonInteractive {
			cfg.Environment = "development"
		} else {
			for {
				ans, err := term.Prompt("Environment (development/production)", "development")
				if err != nil {
					return err
				}
				ans = strings.ToLower(strings.TrimSpace(ans))
				if ans == "development" || ans == "production" {
					cfg.Environment = ans
					break
				}
				term.Error("Invalid environment. Must be 'development' or 'production'.")
			}
		}
	}

	// Step 2: App Name
	if cfg.AppName == "" {
		if cfg.NonInteractive {
			cfg.AppName = "jungo"
		} else {
			name, err := promptAppName(term, "App name (used for docker container/network names)", "jungo")
			if err != nil {
				return err
			}
			cfg.AppName = name
		}
	} else {
		cfg.AppName = stringx.Slug(cfg.AppName)
	}

	// Step 3: Database configuration
	if cfg.DBName == "" {
		if cfg.NonInteractive {
			cfg.DBName = cfg.AppName
		} else {
			name, err := term.Prompt("Database name", cfg.AppName)
			if err != nil {
				return err
			}
			cfg.DBName = strings.TrimSpace(name)
		}
	}

	if cfg.DBUser == "" {
		if cfg.NonInteractive {
			cfg.DBUser = "postgres"
		} else {
			user, err := term.Prompt("Database user", "postgres")
			if err != nil {
				return err
			}
			cfg.DBUser = strings.TrimSpace(user)
		}
	}

	// Password handling: production forbids weak default 'postgres'
	if cfg.DBPassword == "" {
		if cfg.NonInteractive {
			if cfg.Environment == "production" {
				cfg.DBPassword = generateSecurePassword(24)
			} else {
				cfg.DBPassword = "postgres"
			}
		} else {
			for {
				defaultPass := "postgres"
				promptLabel := "Database password"
				if cfg.Environment == "production" {
					defaultPass = ""
					promptLabel = "Database password (required strong password for production)"
				}

				pass, err := term.Password(promptLabel, defaultPass)
				if err != nil {
					return err
				}
				pass = strings.TrimSpace(pass)

				if cfg.Environment == "production" {
					if pass == "" || pass == "postgres" || pass == "root" || pass == "admin" || len(pass) < 8 {
						term.Error("Production password must be at least 8 characters and cannot be a default like 'postgres'.")
						genConfirm, _ := term.Confirm("Would you like to auto-generate a secure random password?", true)
						if genConfirm {
							cfg.DBPassword = generateSecurePassword(24)
							term.Success("Generated strong database password")
							break
						}
						continue
					}
				}
				cfg.DBPassword = pass
				break
			}
		}
	}

	// Step 4: Ports
	if cfg.APIServerPort == 0 {
		if cfg.NonInteractive {
			cfg.APIServerPort = 8080
		} else {
			port, err := promptPort(term, "App port (host)", 8080, 0)
			if err != nil {
				return err
			}
			cfg.APIServerPort = port
		}
	}

	if cfg.DBPort == 0 {
		if cfg.NonInteractive {
			cfg.DBPort = 5432
		} else {
			port, err := promptPort(term, "Database port (host)", 5432, cfg.APIServerPort)
			if err != nil {
				return err
			}
			cfg.DBPort = port
		}
	}

	// Step 5: CI Provider
	if cfg.CIProvider == "" {
		if cfg.NonInteractive {
			cfg.CIProvider = "github"
		} else {
			ans, err := term.Select("Release CI", []string{"github", "gitlab", "none"}, "github")
			if err != nil {
				return err
			}
			cfg.CIProvider = ans
		}
	}

	// Step 6: Git repository decision
	gitStatus := "Preserve (keep history)"
	fi, gitErr := os.Stat(".git")
	if os.IsNotExist(gitErr) {
		gitStatus = "Initialize new repo"
	} else if gitErr == nil && fi.IsDir() {
		if cfg.ResetGit {
			cfg.ResetGitChoice = true
			gitStatus = "Reset (start fresh with no commits)"
		} else if !cfg.NonInteractive {
			term.Warn("An existing Git repository with commit history was detected.")
			term.Info("Resetting will start a fresh repository with no commits.")
			resetConfirm, err := term.Confirm("Reset Git history to start fresh with no commits?", false)
			if err != nil {
				return err
			}
			cfg.ResetGitChoice = resetConfirm
			if resetConfirm {
				gitStatus = "Reset (start fresh with no commits)"
			} else {
				gitStatus = "Preserve (keep history)"
			}
		} else {
			gitStatus = "Preserve (keep history)"
		}
	} else if gitErr == nil && !fi.IsDir() {
		gitStatus = "Preserve (Git worktree/submodule)"
	}

	// Step 7: Git hooks decision
	if !cfg.NonInteractive {
		confirmHooks, err := term.Confirm("Configure Git hooks for conventional commits & pre-push checks?", cfg.SetupGitHooks)
		if err != nil {
			return err
		}
		cfg.SetupGitHooks = confirmHooks
	}
	hooksStatus := "Disabled"
	if cfg.SetupGitHooks {
		hooksStatus = "Enabled (.githooks: conventional commits & pre-push)"
	}

	// Step 8: Configuration Review & Final Confirmation
	fmt.Println()
	term.Box("CONFIGURATION REVIEW", []string{
		fmt.Sprintf("App Name     : %s", cfg.AppName),
		fmt.Sprintf("Environment  : %s", cfg.Environment),
		fmt.Sprintf("API Port     : %d", cfg.APIServerPort),
		fmt.Sprintf("Database     : %s (port %d, user: %s)", cfg.DBName, cfg.DBPort, cfg.DBUser),
		fmt.Sprintf("CI/CD        : %s", cfg.CIProvider),
		fmt.Sprintf("Git History  : %s", gitStatus),
		fmt.Sprintf("Git Hooks    : %s", hooksStatus),
	})
	fmt.Println()

	if !cfg.NonInteractive {
		proceed, err := term.Confirm("Proceed with initialization and apply changes?", true)
		if err != nil {
			return err
		}
		if !proceed {
			term.Info("Initialization cancelled. No files or Git history were changed.")
			return ErrSetupCancelled
		}
		fmt.Println()
	}

	// Step 9: Security & Secrets Generation
	term.Section("Security & Keys")
	tokenHMACSecret, err := generateKeyBase64(32)
	if err != nil {
		return fmt.Errorf("generate HMAC secret: %w", err)
	}
	tokenEncryptionKey, err := generateKeyBase64(32)
	if err != nil {
		return fmt.Errorf("generate encryption key: %w", err)
	}
	internalSecret, err := generateSecretHex(24)
	if err != nil {
		return fmt.Errorf("generate internal secret: %w", err)
	}
	tracerValue, err := generateTracerDigits(4)
	if err != nil {
		return fmt.Errorf("generate tracer value: %w", err)
	}

	term.Success("Generated cryptographically secure AUTH_TOKEN_HMAC_SECRET (32-byte base64)")
	term.Success("Generated cryptographically secure AUTH_TOKEN_ENCRYPTION_KEY (32-byte base64)")
	term.Success("Generated cryptographically secure AUTH_INTERNAL_SECRET (hex)")

	// Step 10: Dotenv Generation
	replacements := map[string]string{
		"APP_NAME":                  cfg.AppName,
		"DB_NAME":                   cfg.DBName,
		"DB_USER":                   cfg.DBUser,
		"DB_PASSWORD":               cfg.DBPassword,
		"API_SERVER_PORT":           strconv.Itoa(cfg.APIServerPort),
		"DB_PORT":                   strconv.Itoa(cfg.DBPort),
		"AUTH_TOKEN_HMAC_SECRET":    tokenHMACSecret,
		"AUTH_TOKEN_ENCRYPTION_KEY": tokenEncryptionKey,
		"AUTH_INTERNAL_SECRET":      internalSecret,
		"TRACER_DEBUG_VALUE":        tracerValue,
		"API_ENVIRONMENT":           cfg.Environment,
	}

	if cfg.Environment == "production" {
		replacements["GIN_MODE"] = "release"
		replacements["LOG_APP_LEVEL"] = "info"
		replacements["DB_QUERY_LOGGING"] = "false"
		replacements["RECAPTCHA_MOCK"] = "false"
	}

	if err := generateEnvFile(".env.example", ".env", replacements); err != nil {
		return fmt.Errorf("generate .env: %w", err)
	}
	term.Success("Generated private .env with restricted permissions (0600)")

	// Step 11: CI/CD Generation
	switch cfg.CIProvider {
	case "github":
		if err := generateGitHubWorkflow(term, cfg.AppName); err != nil {
			return err
		}
	case "gitlab":
		if err := generateGitLabCI(term, cfg.AppName); err != nil {
			return err
		}
	}

	// Step 12: Git safety & initialization
	term.Section("Git Repository")
	if err := executeGitSetup(term, cfg); err != nil {
		term.Warn("Git handling notice: %v", err)
	}

	// Step 13: Git hooks setup
	if cfg.SetupGitHooks {
		term.Section("Git Hooks")
		if err := setupGitHooks(term); err != nil {
			term.Warn("Git hooks notice: %v", err)
		}
	}

	// Step 14: Check developer tools (docker, task)
	term.Section("Developer Tools")
	checkTools(term, cfg.NonInteractive)

	// Step 15: Completion summary
	fmt.Println()
	term.Success("Project initialization completed successfully!")
	fmt.Printf("\nNext steps:\n")
	fmt.Printf("  1. task app-dev-bg   › Start PostgreSQL & App containers (detached)\n")
	fmt.Printf("  2. task migrate-up   › Apply migrations & demo seed (pure Go, no psql)\n")
	fmt.Printf("  3. task app-logs     › Follow app logs\n\n")

	return nil
}

func preflightCheck(term *console.Terminal, cfg *Config) error {
	if _, err := os.Stat(".env.example"); os.IsNotExist(err) {
		return fmt.Errorf(".env.example template not found. Please run this command from the repository root")
	}

	if _, err := os.Stat(".env"); err == nil && !cfg.ForceOverwrite {
		if cfg.NonInteractive {
			return fmt.Errorf(".env already exists (use --force to overwrite)")
		}

		term.Warn("An existing .env file was found.")
		confirm, err := term.Confirm("Do you want to re-configure and overwrite .env?", false)
		if err != nil {
			return err
		}

		if !confirm {
			term.Info("Setup skipped. Your existing .env file remains unchanged.")
			fmt.Printf("\nTip: Run task app-dev-bg to start your application.\n\n")
			return ErrSetupCancelled
		}

		cfg.ForceOverwrite = true
		fmt.Println()
	}

	return nil
}

func generateKeyBase64(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func generateSecretHex(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func generateTracerDigits(digits int) (string, error) {
	maxVal := big.NewInt(10000)
	n, err := rand.Int(rand.Reader, maxVal)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n.Int64()), nil
}

func generateSecurePassword(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+"
	b := make([]byte, length)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		b[i] = charset[n.Int64()]
	}
	return string(b)
}

func formatEnvValue(v string) string {
	if strings.ContainsAny(v, " \t#'\"\\") {
		escaped := strings.ReplaceAll(v, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return v
}

func generateEnvFile(examplePath, envPath string, replacements map[string]string) error {
	content, err := os.ReadFile(examplePath)
	if err != nil {
		return err
	}

	lines := strings.Split(string(content), "\n")
	foundKeys := make(map[string]bool)

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(line, "=") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		key := strings.TrimSpace(parts[0])

		if newVal, ok := replacements[key]; ok {
			lines[i] = fmt.Sprintf("%s=%s", key, formatEnvValue(newVal))
			foundKeys[key] = true
		}
	}

	for k := range replacements {
		if !foundKeys[k] {
			return fmt.Errorf("required key %s not found in %s", k, examplePath)
		}
	}

	tmpPath := fmt.Sprintf("%s.tmp.%d", envPath, os.Getpid())
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	output := strings.Join(lines, "\n")
	if err := os.WriteFile(tmpPath, []byte(output), 0600); err != nil {
		return err
	}

	_ = os.Chmod(tmpPath, 0600)
	return os.Rename(tmpPath, envPath)
}

func executeGitSetup(term *console.Terminal, cfg *Config) error {
	fi, err := os.Stat(".git")
	if os.IsNotExist(err) {
		cmd := exec.Command("git", "init", "-q")
		if err := cmd.Run(); err == nil {
			term.Success("Initialized fresh Git repository")
		}
		return nil
	}

	if err != nil {
		return err
	}

	if !fi.IsDir() {
		term.Info(".git is a file (Git worktree / submodule detected). Preserving existing Git setup.")
		return nil
	}

	if cfg.ResetGitChoice {
		return performGitReset(term)
	}

	term.Info("Existing Git repository preserved.")
	return nil
}

func performGitReset(term *console.Terminal) error {
	bakPath := fmt.Sprintf(".git.bak.%d", time.Now().Unix())
	if err := os.Rename(".git", bakPath); err != nil {
		if err := os.RemoveAll(".git"); err != nil {
			return fmt.Errorf("remove .git: %w", err)
		}
	} else {
		term.Info("Existing Git history safely backed up to %s", bakPath)
	}

	cmd := exec.Command("git", "init", "-q")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git init: %w", err)
	}
	term.Success("Reset Git history (fresh repository, no commits yet)")
	return nil
}

func setupGitHooks(term *console.Terminal) error {
	hooksDir := ".githooks"
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return fmt.Errorf("create .githooks directory: %w", err)
	}

	commitMsgPath := filepath.Join(hooksDir, "commit-msg")
	if _, err := os.Stat(commitMsgPath); os.IsNotExist(err) {
		if err := os.WriteFile(commitMsgPath, []byte(commitMsgHookScript), 0755); err != nil {
			return fmt.Errorf("write commit-msg hook: %w", err)
		}
	} else {
		_ = os.Chmod(commitMsgPath, 0755)
	}

	prePushPath := filepath.Join(hooksDir, "pre-push")
	if _, err := os.Stat(prePushPath); os.IsNotExist(err) {
		if err := os.WriteFile(prePushPath, []byte(prePushHookScript), 0755); err != nil {
			return fmt.Errorf("write pre-push hook: %w", err)
		}
	} else {
		_ = os.Chmod(prePushPath, 0755)
	}

	if _, err := os.Stat(".git"); err == nil {
		cmd := exec.Command("git", "config", "core.hooksPath", ".githooks")
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("set git core.hooksPath: %w", err)
		}
	}

	term.Success("Configured Git hooks (.githooks: commit-msg, pre-push)")
	return nil
}

const commitMsgHookScript = `#!/bin/sh
# Conventional Commits verification hook

COMMIT_MSG_FILE="$1"

if [ -z "$COMMIT_MSG_FILE" ] || [ ! -f "$COMMIT_MSG_FILE" ]; then
    echo "commit-msg hook: missing commit message file" >&2
    exit 1
fi

FIRST_LINE=$(head -n 1 "$COMMIT_MSG_FILE" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')

# Skip automatic commits
case "$FIRST_LINE" in
    Merge*|"Fixup!"*|"Squash!"*|"fixup!"*|"squash!"*|"Revert \""*)
        exit 0
        ;;
esac

# Reject empty commit message
if [ -z "$FIRST_LINE" ]; then
    printf "\033[31m✖ Commit message cannot be empty!\033[0m\n" >&2
    exit 1
fi

# Conventional commits pattern:
# Format: <type>(<scope>): <subject> OR <type>: <subject>
# Allowed types: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert
PATTERN='^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-zA-Z0-9_/-]+\))?!?: [^[:space:]].{7,}$'

if ! echo "$FIRST_LINE" | grep -Eq "$PATTERN"; then
    printf "\033[31m✖ Invalid commit message format!\033[0m\n\n" >&2
    printf "  Your commit message was:\n" >&2
    printf "  \033[33m%s\033[0m\n\n" "$FIRST_LINE" >&2
    printf "\033[36mConventional Commits format is required:\033[0m\n" >&2
    printf "  <type>(<scope>): <subject>\n\n" >&2
    printf "Allowed types:\n" >&2
    printf "  feat     A new feature\n" >&2
    printf "  fix      A bug fix\n" >&2
    printf "  docs     Documentation changes\n" >&2
    printf "  style    Code style changes (formatting, etc)\n" >&2
    printf "  refactor Code refactoring without changing behavior\n" >&2
    printf "  perf     Performance improvements\n" >&2
    printf "  test     Adding or updating tests\n" >&2
    printf "  build    Build system or dependency updates\n" >&2
    printf "  ci       CI/CD configuration changes\n" >&2
    printf "  chore    Maintenance and tooling tasks\n" >&2
    printf "  revert   Reverting a previous commit\n\n" >&2
    printf "Examples:\n" >&2
    printf "  \033[32mfeat(auth): implement oauth2 google login\033[0m\n" >&2
    printf "  \033[32mfix(user): validate email domain before registration\033[0m\n" >&2
    printf "  \033[32mdocs(readme): update deployment instructions for task\033[0m\n\n" >&2
    exit 1
fi

# Reject trailing period
case "$FIRST_LINE" in
    *.)
        printf "\033[31m✖ Commit message must not end with a period (.)\033[0m\n" >&2
        exit 1
        ;;
esac

exit 0
`

const prePushHookScript = `#!/bin/sh
# Pre-push verification hook: ensures static analysis and tests pass before pushing

printf "\033[36m› Running pre-push checks (go vet & go test)...\033[0m\n"

if ! go vet ./...; then
    printf "\033[31m✖ 'go vet' failed. Fix static analysis issues before pushing.\033[0m\n" >&2
    exit 1
fi

if ! go test ./...; then
    printf "\033[31m✖ 'go test' failed. Fix failing tests before pushing.\033[0m\n" >&2
    exit 1
fi

printf "\033[32m✔ Pre-push checks passed successfully.\033[0m\n"
exit 0
`

func generateGitHubWorkflow(term *console.Terminal, appName string) error {
	wfPath := filepath.Join(".github", "workflows", "release.yml")
	if _, err := os.Stat(wfPath); err == nil {
		term.Info("%s already exists (skipping creation)", wfPath)
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(wfPath), 0755); err != nil {
		return err
	}

	content := fmt.Sprintf(`name: release

on:
  push:
    tags: ["v*"]

permissions:
  contents: write

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod

      - run: go test ./...

      - name: Build
        env:
          CGO_ENABLED: "0"
          GOOS: linux
          GOARCH: arm64
        run: |
          mkdir -p dist/internal/database/primary dist/storage/uploads dist/storage/logs
          go build -ldflags="-s -w" -o dist/api ./cmd/api
          go build -ldflags="-s -w" -o dist/console ./cmd/console
          cp -r internal/database/primary/migrations internal/database/primary/functions dist/internal/database/primary/
          cp .env.example dist/
          tar -czf %s-${GITHUB_REF_NAME}-linux-arm64.tar.gz -C dist .
          cp dist/api api-linux-arm64
          cp dist/console console-linux-arm64

      - run: gh release create "$GITHUB_REF_NAME" %s-*.tar.gz api-linux-arm64 console-linux-arm64 --generate-notes
        env:
          GH_TOKEN: ${{ github.token }}
`, appName, appName)

	if err := os.WriteFile(wfPath, []byte(content), 0644); err != nil {
		return err
	}
	term.Success("Created %s", wfPath)
	return nil
}

func generateGitLabCI(term *console.Terminal, appName string) error {
	ciPath := ".gitlab-ci.yml"
	if _, err := os.Stat(ciPath); err == nil {
		term.Info("%s already exists (skipping creation)", ciPath)
		return nil
	}

	goVersion := "1.24"
	if modContent, err := os.ReadFile("go.mod"); err == nil {
		for _, l := range strings.Split(string(modContent), "\n") {
			if strings.HasPrefix(l, "go ") {
				goVersion = strings.TrimSpace(strings.TrimPrefix(l, "go "))
				break
			}
		}
	}

	content := fmt.Sprintf(`# Push a v* tag to build and publish a release.
stages: [build, release]

variables:
  PACKAGE_URL: "${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/generic/%s/${CI_COMMIT_TAG}"

build:
  stage: build
  image: golang:%s
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
  variables:
    CGO_ENABLED: "0"
    GOOS: linux
    GOARCH: arm64
  script:
    - go test ./...
    - mkdir -p dist/internal/database/primary dist/storage/uploads dist/storage/logs
    - go build -ldflags="-s -w" -o dist/api ./cmd/api
    - go build -ldflags="-s -w" -o dist/console ./cmd/console
    - cp -r internal/database/primary/migrations internal/database/primary/functions dist/internal/database/primary/
    - cp .env.example dist/
    - tar -czf %s-${CI_COMMIT_TAG}-linux-arm64.tar.gz -C dist .
    - cp dist/api api-linux-arm64
    - cp dist/console console-linux-arm64
    - |
      for f in %s-${CI_COMMIT_TAG}-linux-arm64.tar.gz api-linux-arm64 console-linux-arm64; do
        curl --fail-with-body -H "JOB-TOKEN: ${CI_JOB_TOKEN}" --upload-file "$f" "${PACKAGE_URL}/$f"
      done

release:
  stage: release
  image: registry.gitlab.com/gitlab-org/cli:latest
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
  script:
    - echo "Releasing $CI_COMMIT_TAG"
  release:
    tag_name: $CI_COMMIT_TAG
    description: "Release $CI_COMMIT_TAG"
    assets:
      links:
        - name: %s-${CI_COMMIT_TAG}-linux-arm64.tar.gz
          url: "${PACKAGE_URL}/%s-${CI_COMMIT_TAG}-linux-arm64.tar.gz"
        - name: api-linux-arm64
          url: "${PACKAGE_URL}/api-linux-arm64"
        - name: console-linux-arm64
          url: "${PACKAGE_URL}/console-linux-arm64"
`, appName, goVersion, appName, appName, appName, appName)

	if err := os.WriteFile(ciPath, []byte(content), 0644); err != nil {
		return err
	}
	term.Success("Created %s", ciPath)
	return nil
}

func checkTools(term *console.Terminal, nonInteractive bool) {
	if _, err := exec.LookPath("docker"); err == nil {
		term.Success("Found docker")
	} else {
		term.Warn("docker is not installed or not in PATH (needed for app-dev)")
	}

	if _, err := exec.LookPath("task"); err == nil {
		term.Success("Found task runner (go-task)")
	} else {
		term.Warn("Task runner (go-task) is not installed in PATH.")
		shouldInstall := false
		if !nonInteractive {
			confirm, _ := term.Confirm("Would you like to install go-task via Go now?", true)
			shouldInstall = confirm
		}

		if shouldInstall {
			term.Info("Running: go install github.com/go-task/task/v3/cmd/task@latest...")
			cmd := exec.Command("go", "install", "github.com/go-task/task/v3/cmd/task@latest")
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				term.Warn("Could not install go-task automatically: %v", err)
				term.Info("You can install it manually: https://taskfile.dev/installation/")
			} else {
				term.Success("Successfully installed go-task!")
				if _, err := exec.LookPath("task"); err != nil {
					goBin := filepath.Join(os.Getenv("GOPATH"), "bin")
					if os.Getenv("GOPATH") == "" {
						home, _ := os.UserHomeDir()
						goBin = filepath.Join(home, "go", "bin")
					}
					if runtime.GOOS == "windows" {
						term.Info("Note: Make sure '%s' is in your system PATH.", goBin)
					} else {
						term.Info("Note: Add 'export PATH=\"$PATH:%s\"' to your ~/.bashrc or ~/.zshrc.", goBin)
					}
				}
			}
		} else {
			term.Info("To install task runner manually: https://taskfile.dev/installation/")
		}
	}
}
