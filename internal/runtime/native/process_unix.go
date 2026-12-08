//go:build !windows && !linux

package native

import (
	"os/exec"
	"syscall"
)

func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func configureCgroupCommand(cmd *exec.Cmd, _ int) {}

func signalProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
}

func killProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if err == syscall.ESRCH {
		return nil
	}
	return err
}

func signalRecord(record *processRecord) error { return signalProcess(record.cmd) }
func killRecord(record *processRecord) error   { return killProcess(record.cmd) }

func validatePlatformExecutable(string) error { return nil }

func CgroupResourceLimitsAvailable(string) bool { return false }
