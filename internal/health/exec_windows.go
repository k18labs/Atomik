//go:build windows

package health

import (
	"context"
	"io"
	"os/exec"
)

// Windows execution is development-only for Atomik; CommandContext still
// ensures the direct probe process is terminated when its timeout expires.
func runExecutable(ctx context.Context, executable string, environment []string) error {
	cmd := exec.CommandContext(ctx, executable)
	cmd.Env = append([]string{}, environment...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Run()
}
