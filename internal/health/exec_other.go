//go:build !linux && !windows

package health

import (
	"context"
	"errors"
)

func runExecutable(context.Context, string, []string) error {
	return errors.New("exec health probes are unavailable on this platform")
}
