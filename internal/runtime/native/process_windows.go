//go:build windows

package native

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func configureCommand(*exec.Cmd) {}

func configureCgroupCommand(*exec.Cmd, int) {}

func configurePinnedExecutable(*exec.Cmd, *os.File, string) error {
	return fmt.Errorf("pinned signature-verified executable launch requires Linux procfs: %w", ErrUnsupportedPolicy)
}

func signatureLaunchSupported() bool { return false }

func CgroupResourceLimitsAvailable(string) bool { return false }

func signalProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Signal(os.Interrupt)
}

func killProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalRecord(record *processRecord) error { return signalProcess(record.cmd) }
func killRecord(record *processRecord) error   { return killProcess(record.cmd) }

func validatePlatformExecutable(path string) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".bat", ".cmd", ".ps1":
		return fmt.Errorf("script launcher %q is unsupported by the native runtime; configure a native executable", path)
	default:
		return nil
	}
}
