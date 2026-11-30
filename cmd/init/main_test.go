package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jun-develop/junkit/console"
)

func TestGenerateKeyBase64(t *testing.T) {
	key, err := generateKeyBase64(32)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("failed to decode base64 key: %v", err)
	}

	if len(decoded) != 32 {
		t.Errorf("decoded length = %d; want 32", len(decoded))
	}

	key2, _ := generateKeyBase64(32)
	if key == key2 {
		t.Errorf("expected different random keys, got identical: %s", key)
	}
}

func TestGenerateSecretHex(t *testing.T) {
	secret, err := generateSecretHex(24)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	decoded, err := hex.DecodeString(secret)
	if err != nil {
		t.Fatalf("failed to decode hex secret: %v", err)
	}

	if len(decoded) != 24 {
		t.Errorf("decoded length = %d; want 24", len(decoded))
	}

	secret2, _ := generateSecretHex(24)
	if secret == secret2 {
		t.Errorf("expected different random secrets, got identical: %s", secret)
	}
}

func TestGenerateTracerDigits(t *testing.T) {
	tracer, err := generateTracerDigits(4)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(tracer) != 4 {
		t.Errorf("tracer length = %d; want 4", len(tracer))
	}

	for _, c := range tracer {
		if c < '0' || c > '9' {
			t.Errorf("tracer contains non-digit character: %c", c)
		}
	}
}

func TestGenerateSecurePassword(t *testing.T) {
	pwd := generateSecurePassword(24)
	if len(pwd) != 24 {
		t.Errorf("password length = %d; want 24", len(pwd))
	}

	pwd2 := generateSecurePassword(24)
	if pwd == pwd2 {
		t.Errorf("expected different random passwords")
	}
}

func TestFormatEnvValue(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"jungo", "jungo"},
		{"hello world", `"hello world"`},
		{"pass#123", `"pass#123"`},
		{`pass\word`, `"pass\\word"`},
		{`quote"test`, `"quote\"test"`},
	}

	for _, tt := range tests {
		got := formatEnvValue(tt.input)
		if got != tt.expected {
			t.Errorf("formatEnvValue(%q) = %q; want %q", tt.input, got, tt.expected)
		}
	}
}

func TestGenerateEnvFile_SpecialCharacters(t *testing.T) {
	tmpDir := t.TempDir()
	exampleFile := filepath.Join(tmpDir, ".env.example")
	envFile := filepath.Join(tmpDir, ".env")

	exampleContent := `APP_NAME=jungo
DB_NAME=jungo
DB_USER=postgres
DB_PASSWORD=postgres
API_SERVER_PORT=8080
DB_PORT=5432
AUTH_TOKEN_HMAC_SECRET=
AUTH_TOKEN_ENCRYPTION_KEY=
AUTH_INTERNAL_SECRET=
TRACER_DEBUG_VALUE=
API_ENVIRONMENT=development
# Comments should remain
GIN_MODE=debug
`
	if err := os.WriteFile(exampleFile, []byte(exampleContent), 0644); err != nil {
		t.Fatalf("write example file: %v", err)
	}

	replacements := map[string]string{
		"APP_NAME":                  "my-custom-app",
		"DB_NAME":                   "my-custom-db",
		"DB_USER":                   "custom_user",
		"DB_PASSWORD":               `p\1&2/3# 'quoted" =plus+`,
		"API_SERVER_PORT":           "9000",
		"DB_PORT":                   "5433",
		"AUTH_TOKEN_HMAC_SECRET":    "hmac_secret_value",
		"AUTH_TOKEN_ENCRYPTION_KEY": "enc_key_value",
		"AUTH_INTERNAL_SECRET":      "internal_secret_value",
		"TRACER_DEBUG_VALUE":        "1234",
		"API_ENVIRONMENT":           "production",
		"GIN_MODE":                  "release",
	}

	if err := generateEnvFile(exampleFile, envFile, replacements); err != nil {
		t.Fatalf("generateEnvFile failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(envFile)
		if err != nil {
			t.Fatalf("stat env file: %v", err)
		}
		mode := fi.Mode().Perm()
		if mode != 0600 {
			t.Errorf("env file permission = %o; want 0600", mode)
		}
	}

	result, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}

	contentStr := string(result)
	if !strings.Contains(contentStr, "APP_NAME=my-custom-app") {
		t.Errorf("missing APP_NAME in generated file")
	}
	if !strings.Contains(contentStr, `DB_PASSWORD="p\\1&2/3# 'quoted\" =plus+"`) {
		t.Errorf("DB_PASSWORD with special characters not serialized correctly. Got:\n%s", contentStr)
	}
	if !strings.Contains(contentStr, "# Comments should remain") {
		t.Errorf("comments were stripped from generated file")
	}
}

func TestRunInit_NonInteractive(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		_ = os.Chdir(origDir)
	}()

	repoRoot := origDir
	for {
		if _, err := os.Stat(filepath.Join(repoRoot, ".env.example")); err == nil {
			break
		}
		parent := filepath.Dir(repoRoot)
		if parent == repoRoot {
			t.Fatalf("could not locate .env.example in ancestors of %s", origDir)
		}
		repoRoot = parent
	}

	repoExample, err := os.ReadFile(filepath.Join(repoRoot, ".env.example"))
	if err != nil {
		t.Fatalf("read repo .env.example: %v", err)
	}
	if err := os.WriteFile(".env.example", repoExample, 0644); err != nil {
		t.Fatalf("write temp .env.example: %v", err)
	}

	var stdout, stderr bytes.Buffer
	term := console.New(
		console.WithInput(strings.NewReader("")),
		console.WithOutput(&stdout),
		console.WithErrorOutput(&stderr),
		console.WithColor(false),
	)

	cfg := &Config{
		AppName:        "test-app",
		DBName:         "test-db",
		DBUser:         "test-user",
		DBPassword:     "test-pass",
		APIServerPort:  8088,
		DBPort:         5439,
		Environment:    "development",
		CIProvider:     "github",
		NonInteractive: true,
	}

	if err := runInit(term, cfg); err != nil {
		t.Fatalf("runInit failed: %v\nstderr: %s", err, stderr.String())
	}

	envData, err := os.ReadFile(".env")
	if err != nil {
		t.Fatalf("read .env: %v", err)
	}

	envStr := string(envData)
	if !strings.Contains(envStr, "APP_NAME=test-app") {
		t.Errorf("expected APP_NAME=test-app in .env")
	}
	if !strings.Contains(envStr, "API_SERVER_PORT=8088") {
		t.Errorf("expected API_SERVER_PORT=8088 in .env")
	}
	if !strings.Contains(envStr, "DB_PORT=5439") {
		t.Errorf("expected DB_PORT=5439 in .env")
	}

	wfPath := filepath.Join(".github", "workflows", "release.yml")
	if _, err := os.Stat(wfPath); os.IsNotExist(err) {
		t.Errorf("expected %s to be created", wfPath)
	}
}

func TestPreflightCheck(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		_ = os.Chdir(origDir)
	}()

	var buf bytes.Buffer
	term := console.New(
		console.WithInput(strings.NewReader("n\n")),
		console.WithOutput(&buf),
		console.WithErrorOutput(&buf),
		console.WithColor(false),
	)

	cfg := &Config{NonInteractive: true}
	if err := preflightCheck(term, cfg); err == nil {
		t.Errorf("preflightCheck should fail when .env.example is missing")
	}

	_ = os.WriteFile(".env.example", []byte("TEST=1\n"), 0644)
	if err := preflightCheck(term, cfg); err != nil {
		t.Errorf("preflightCheck should succeed: %v", err)
	}

	_ = os.WriteFile(".env", []byte("TEST=1\n"), 0600)
	if err := preflightCheck(term, cfg); err == nil {
		t.Errorf("preflightCheck should fail when .env exists and force is false in non-interactive")
	}

	cfg.NonInteractive = false
	termDeclined := console.New(
		console.WithInput(strings.NewReader("n\n")),
		console.WithOutput(&buf),
		console.WithErrorOutput(&buf),
		console.WithColor(false),
	)
	if err := preflightCheck(termDeclined, cfg); err != ErrSetupCancelled {
		t.Errorf("preflightCheck should return ErrSetupCancelled when user declines: %v", err)
	}

	cfg.ForceOverwrite = true
	if err := preflightCheck(term, cfg); err != nil {
		t.Errorf("preflightCheck should succeed with force=true: %v", err)
	}
}

func TestRunInit_InteractiveCancelled(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		_ = os.Chdir(origDir)
	}()

	repoRoot := origDir
	for {
		if _, err := os.Stat(filepath.Join(repoRoot, ".env.example")); err == nil {
			break
		}
		parent := filepath.Dir(repoRoot)
		if parent == repoRoot {
			t.Fatalf("could not locate .env.example in ancestors of %s", origDir)
		}
		repoRoot = parent
	}

	repoExample, err := os.ReadFile(filepath.Join(repoRoot, ".env.example"))
	if err != nil {
		t.Fatalf("read repo .env.example: %v", err)
	}
	if err := os.WriteFile(".env.example", repoExample, 0644); err != nil {
		t.Fatalf("write temp .env.example: %v", err)
	}

	// Simulating input:
	// 1. git hooks prompt: "y\n"
	// 2. review confirmation "Proceed with initialization and apply changes?": "n\n"
	input := "y\nn\n"
	var stdout, stderr bytes.Buffer
	term := console.New(
		console.WithInput(strings.NewReader(input)),
		console.WithOutput(&stdout),
		console.WithErrorOutput(&stderr),
		console.WithColor(false),
	)

	cfg := &Config{
		AppName:        "test-app",
		DBName:         "test-db",
		DBUser:         "test-user",
		DBPassword:     "test-pass",
		APIServerPort:  8088,
		DBPort:         5439,
		Environment:    "development",
		CIProvider:     "github",
		SetupGitHooks:  true,
		NonInteractive: false, // interactive!
	}

	err = runInit(term, cfg)
	if err != ErrSetupCancelled {
		t.Fatalf("expected ErrSetupCancelled, got %v", err)
	}

	// Verify no files were created when cancelled
	if _, err := os.Stat(".env"); err == nil {
		t.Errorf(".env should not have been created after cancellation")
	}
	if _, err := os.Stat(".github"); err == nil {
		t.Errorf(".github should not have been created after cancellation")
	}
	if _, err := os.Stat(".githooks"); err == nil {
		t.Errorf(".githooks should not have been created after cancellation")
	}

	outStr := stdout.String()
	if !strings.Contains(outStr, "CONFIGURATION REVIEW") {
		t.Errorf("expected CONFIGURATION REVIEW box in output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Initialization cancelled") {
		t.Errorf("expected cancellation message in output, got:\n%s", outStr)
	}
}

func TestRunInit_InteractiveConfirmed(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		_ = os.Chdir(origDir)
	}()

	repoRoot := origDir
	for {
		if _, err := os.Stat(filepath.Join(repoRoot, ".env.example")); err == nil {
			break
		}
		parent := filepath.Dir(repoRoot)
		if parent == repoRoot {
			t.Fatalf("could not locate .env.example in ancestors of %s", origDir)
		}
		repoRoot = parent
	}

	repoExample, err := os.ReadFile(filepath.Join(repoRoot, ".env.example"))
	if err != nil {
		t.Fatalf("read repo .env.example: %v", err)
	}
	if err := os.WriteFile(".env.example", repoExample, 0644); err != nil {
		t.Fatalf("write temp .env.example: %v", err)
	}

	// Simulating input:
	// 1. git hooks prompt: "y\n"
	// 2. review confirmation "Proceed with initialization and apply changes?": "y\n"
	input := "y\ny\n"
	var stdout, stderr bytes.Buffer
	term := console.New(
		console.WithInput(strings.NewReader(input)),
		console.WithOutput(&stdout),
		console.WithErrorOutput(&stderr),
		console.WithColor(false),
	)

	cfg := &Config{
		AppName:        "test-app",
		DBName:         "test-db",
		DBUser:         "test-user",
		DBPassword:     "test-pass",
		APIServerPort:  8088,
		DBPort:         5439,
		Environment:    "development",
		CIProvider:     "github",
		SetupGitHooks:  true,
		NonInteractive: false, // interactive!
	}

	if err := runInit(term, cfg); err != nil {
		t.Fatalf("runInit failed: %v\nstderr: %s", err, stderr.String())
	}

	// Verify files were created
	if _, err := os.Stat(".env"); err != nil {
		t.Errorf(".env should exist after confirmation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".github", "workflows", "release.yml")); err != nil {
		t.Errorf(".github release workflow should exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".githooks", "commit-msg")); err != nil {
		t.Errorf(".githooks/commit-msg should exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(".githooks", "pre-push")); err != nil {
		t.Errorf(".githooks/pre-push should exist: %v", err)
	}

	outStr := stdout.String()
	if !strings.Contains(outStr, "CONFIGURATION REVIEW") {
		t.Errorf("expected CONFIGURATION REVIEW box in output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Project initialization completed successfully") {
		t.Errorf("expected success message in output, got:\n%s", outStr)
	}
}

func TestSetupGitHooks(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() {
		_ = os.Chdir(origDir)
	}()

	var buf bytes.Buffer
	term := console.New(
		console.WithInput(strings.NewReader("")),
		console.WithOutput(&buf),
		console.WithErrorOutput(&buf),
		console.WithColor(false),
	)

	if err := setupGitHooks(term); err != nil {
		t.Fatalf("setupGitHooks failed: %v", err)
	}

	commitMsgPath := filepath.Join(".githooks", "commit-msg")
	prePushPath := filepath.Join(".githooks", "pre-push")

	data1, err := os.ReadFile(commitMsgPath)
	if err != nil {
		t.Fatalf("read commit-msg hook: %v", err)
	}
	if !strings.Contains(string(data1), "Conventional Commits") {
		t.Errorf("commit-msg hook missing Conventional Commits check")
	}

	data2, err := os.ReadFile(prePushPath)
	if err != nil {
		t.Fatalf("read pre-push hook: %v", err)
	}
	if !strings.Contains(string(data2), "go test") {
		t.Errorf("pre-push hook missing go test check")
	}
}

