package console

import "context"

// Command defines an executable CLI command (e.g. "auth:cleanup-tokens").
type Command interface {
	Signature() string
	Run(ctx context.Context, args []string) error
}
