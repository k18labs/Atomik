//go:build linux

package health

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

func runExecutable(ctx context.Context, executable string, environment []string) error {
	cmd := exec.CommandContext(ctx, executable)
	cmd.Env = append([]string{}, environment...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 100 * time.Millisecond // Bound waits if descendants inherit descriptors.
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	return cmd.Run()
}
