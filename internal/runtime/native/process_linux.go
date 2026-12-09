//go:build linux

package native

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/k18labs/atomik/internal/cgroup"
)

var cgroupProbeCache sync.Map

func configureCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// configurePinnedExecutable passes an already verified open file to the
// child and executes that descriptor through procfs, avoiding a second path
// lookup that could select replaced bytes.
func configurePinnedExecutable(cmd *exec.Cmd, file *os.File, originalPath string) error {
	if cmd == nil || file == nil || originalPath == "" {
		return errors.New("pinned executable inputs are incomplete")
	}
	cmd.Path = "/proc/self/fd/3"
	if len(cmd.Args) == 0 {
		cmd.Args = []string{originalPath}
	} else {
		cmd.Args[0] = originalPath
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	return nil
}

func signatureLaunchSupported() bool { return true }

// configureCgroupCommand puts the process into its cgroup in clone3, before
// execve. A negative fd means that no hard resource limit was requested.
func configureCgroupCommand(cmd *exec.Cmd, fd int) {
	if fd < 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		configureCommand(cmd)
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fd
}

func signalProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
}

func signalRecord(record *processRecord) error {
	if !record.recovered {
		return signalProcess(record.cmd)
	}
	return signalRecoveredGroup(record, unix.SIGTERM)
}

func killRecord(record *processRecord) error {
	if !record.recovered {
		return killProcess(record.cmd)
	}
	return signalRecoveredGroup(record, unix.SIGKILL)
}

func openVerifiedPidfd(pid int, ticks uint64, token string) (int, error) {
	alive, err := verifyProcessIdentity(pid, ticks, token)
	if err != nil {
		return -1, err
	}
	if !alive {
		return -1, os.ErrProcessDone
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return -1, fmt.Errorf("open pidfd (no unsafe signal fallback): %w", err)
	}
	alive, err = verifyProcessIdentity(pid, ticks, token)
	if err != nil || !alive {
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		return -1, os.ErrProcessDone
	}
	return fd, nil
}

func closeProcessHandle(fd int) error {
	if fd < 0 {
		return nil
	}
	return unix.Close(fd)
}

func signalRecoveredGroup(record *processRecord, signal unix.Signal) error {
	if record.pidfd < 0 {
		return errors.New("recovered process has no pinned pidfd")
	}
	// The retained leader pidfd pins the original process-group ID against PID
	// reuse. Open a pidfd for each current group member and recheck its start
	// time and group after opening before signaling that process.
	if alive, err := verifyProcessIdentity(record.pid, record.startTicks, record.token); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if alive {
		if err := verifyProcessNetworkNamespace(record.pid, record.network); err != nil {
			return err
		}
		leaderGroup, _, groupErr := processGroup(record.pid)
		if groupErr != nil {
			return groupErr
		}
		if leaderGroup != record.pid {
			return errors.New("recovered process no longer leads its original process group")
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return fmt.Errorf("scan recovered process group: %w", err)
	}
	var failures []error
	for _, item := range entries {
		pid, parseErr := strconv.Atoi(item.Name())
		if parseErr != nil || pid <= 0 || !item.IsDir() {
			continue
		}
		group, ticks, statErr := processGroup(pid)
		if statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) && !errors.Is(statErr, os.ErrPermission) {
				failures = append(failures, fmt.Errorf("inspect process-group member %d: %w", pid, statErr))
			}
			continue
		}
		if group != record.pid {
			continue
		}
		fd, openErr := unix.PidfdOpen(pid, 0)
		if openErr != nil {
			failures = append(failures, fmt.Errorf("open pidfd for process-group member %d: %w", pid, openErr))
			continue
		}
		groupAgain, ticksAgain, statErr := processGroup(pid)
		if statErr == nil && groupAgain == record.pid && ticksAgain == ticks {
			if nsErr := verifyProcessNetworkNamespace(pid, record.network); nsErr != nil {
				if !errors.Is(nsErr, os.ErrNotExist) {
					failures = append(failures, fmt.Errorf("verify network namespace of process-group member %d: %w", pid, nsErr))
				}
			} else if signalErr := unix.PidfdSendSignal(fd, signal, nil, 0); signalErr != nil && !errors.Is(signalErr, unix.ESRCH) {
				failures = append(failures, fmt.Errorf("signal verified process-group member %d: %w", pid, signalErr))
			}
		}
		_ = unix.Close(fd)
	}
	return errors.Join(failures...)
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
