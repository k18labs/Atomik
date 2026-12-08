//go:build linux

package native

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/k18labs/atomik/internal/cgroup"
)

var cgroupProbeCache sync.Map

func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// configureCgroupCommand puts the process into its cgroup in clone3, before
// execve. A negative fd means that no hard resource limit was requested.
func configureCgroupCommand(cmd *exec.Cmd, fd int) {
	if fd < 0 {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, UseCgroupFD: true, CgroupFD: fd}
}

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

func validatePlatformExecutable(string) error { return nil }

// CgroupResourceLimitsAvailable performs a cached disposable cgroup and
// CLONE_INTO_CGROUP launch probe. It never accepts post-start process moves.
func CgroupResourceLimitsAvailable(root string) bool {
	executable, err := os.Executable()
	if err != nil {
		return false
	}
	key := root + "\x00" + executable
	if cached, ok := cgroupProbeCache.Load(key); ok {
		return cached.(bool)
	}
	available := probeCgroupExec(root, executable) == nil
	cgroupProbeCache.Store(key, available)
	return available
}

func probeCgroupExec(root, executable string) error {
	if err := cgroup.Probe(root, nil); err != nil {
		return err
	}
	executableName := filepath.Base(executable)
	base := strings.TrimSuffix(executableName, filepath.Ext(executableName))
	var args, env []string
	switch {
	case strings.HasSuffix(executableName, ".test"):
		args = []string{"-test.run=^TestCgroupLaunchProbeHelper$"}
		env = []string{"ATOMIK_CGROUP_PROBE_HELPER=1"}
	case base == "atomik" || base == "atomikd":
		args = []string{"version"}
		env = []string{}
	default:
		return fmt.Errorf("cannot safely probe CLONE_INTO_CGROUP for executable %q", filepath.Base(executable))
	}

	var id [16]byte
	// Group names must be random and collision-resistant without using user data.
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("generate cgroup probe identity: %w", err)
	}
	group, err := cgroup.Create(root, fmt.Sprintf("%x", id), cgroup.Limits{CPUMilli: 100, MemoryBytes: 16 << 20, PIDs: 8}, nil)
	if err != nil {
		return err
	}
	defer func() {
		_ = group.Kill()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = group.WaitEmpty(cleanupCtx)
		_ = group.Remove()
	}()

	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, executable, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	configureCommand(cmd)
	configureCgroupCommand(cmd, int(group.FD()))
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("CLONE_INTO_CGROUP launch probe failed: %w", err)
	}
	if err := group.CloseFD(); err != nil {
		_ = group.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("close cgroup probe directory: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("CLONE_INTO_CGROUP launch probe failed: %w", err)
	}
	return nil
}
