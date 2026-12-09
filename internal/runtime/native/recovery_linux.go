//go:build linux

package native

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/k18labs/atomik/internal/network"
)

func processRecoverySupported() bool { return true }

func processStartTicks(pid int) (uint64, error) {
	return readProcStartTicks(pid)
}

func executableIdentity(path string) (uint64, uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("cannot read executable device and inode")
	}
	return uint64(stat.Dev), stat.Ino, nil
}

func executableFileIdentity(file *os.File) (uint64, uint64, error) {
	if file == nil {
		return 0, 0, errors.New("open executable file is required")
	}
	info, err := file.Stat()
	if err != nil {
		return 0, 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("cannot read executable device and inode")
	}
	return uint64(stat.Dev), stat.Ino, nil
}

func readProcStartTicks(pid int) (uint64, error) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	// comm is parenthesized and may itself contain spaces or parentheses.
	close := strings.LastIndexByte(string(b), ')')
	if close < 0 || close+1 >= len(b) {
		return 0, errors.New("malformed /proc stat")
	}
	fields := strings.Fields(string(b[close+1:])) // begins at field 3 (state)
	if len(fields) <= 19 {
		return 0, errors.New("/proc stat lacks process start time")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64) // field 22
	if err != nil || ticks == 0 {
		return 0, errors.New("invalid /proc process start time")
	}
	return ticks, nil
}

func processGroup(pid int) (int, uint64, error) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, err
	}
	close := strings.LastIndexByte(string(b), ')')
	if close < 0 || close+1 >= len(b) {
		return 0, 0, errors.New("malformed /proc stat")
	}
	fields := strings.Fields(string(b[close+1:]))
	if len(fields) <= 19 {
		return 0, 0, errors.New("/proc stat lacks process group or start time")
	}
	group, err := strconv.Atoi(fields[2]) // field 5 (pgrp)
	if err != nil {
		return 0, 0, errors.New("invalid /proc process group")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64) // field 22 (starttime)
	if err != nil || ticks == 0 {
		return 0, 0, errors.New("invalid /proc process start time")
	}
	return group, ticks, nil
}

func processGroupHasMembers(pgid int) (bool, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false, err
	}
	for _, item := range entries {
		_, err := strconv.Atoi(item.Name())
		if err != nil || !item.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", item.Name(), "stat"))
		if err != nil {
			// Other users' proc entries may be unreadable; they cannot join this
			// daemon user's process group. Same-user process stat remains visible.
			continue
		}
		close := strings.LastIndexByte(string(data), ')')
		if close < 0 || close+1 >= len(data) {
			continue
		}
		fields := strings.Fields(string(data[close+1:]))
		if len(fields) <= 2 || fields[2] != strconv.Itoa(pgid) {
			continue
		}
		if fields[0] != "Z" && fields[0] != "X" {
			return true, nil
		}
	}
	return false, nil
}

func verifyProcessIdentity(pid int, expectedTicks uint64, token string) (bool, error) {
	if pid <= 0 || expectedTicks == 0 || token == "" {
		return false, errors.New("incomplete process identity")
	}
	ticks, err := readProcStartTicks(pid)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ticks != expectedTicks {
		return false, errors.New("process ID was reused; start time does not match")
	}
	env, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	if err != nil {
		return false, fmt.Errorf("read process marker: %w", err)
	}
	if !hasRecoveryMarker(env, token) {
		return false, errors.New("process recovery marker does not match")
	}
	return true, nil
}

func hasRecoveryMarker(env []byte, token string) bool {
	for _, value := range strings.Split(string(env), "\x00") {
		if value == "ATOMIK_RECOVERY_MARKER="+token {
			return true
		}
	}
	return false
}

func findVerifiedProcess(entry recoveryEntry) (int, uint64, error) {
	if !processRecoverySupported() {
		return 0, 0, ErrRecoveryUnsupported
	}
	if entry.PID > 0 && entry.StartTicks > 0 {
		alive, err := verifyProcessIdentity(entry.PID, entry.StartTicks, entry.Token)
		if err != nil {
			return 0, 0, fmt.Errorf("verify persisted process %d: %w", entry.PID, err)
		}
		if !alive {
			return 0, 0, errors.New("persisted process is no longer running")
		}
		if err := verifyRecoveryProcess(entry.PID, entry); err != nil {
			return 0, 0, err
		}
		return entry.PID, entry.StartTicks, nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 0, fmt.Errorf("scan processes for launch marker: %w", err)
	}
	foundPID, foundTicks := 0, uint64(0)
	for _, item := range entries {
		pid, err := strconv.Atoi(item.Name())
		if err != nil || !item.IsDir() {
			continue
		}
		env, err := os.ReadFile(filepath.Join("/proc", item.Name(), "environ"))
		if err != nil || !hasRecoveryMarker(env, entry.Token) {
			continue
		}
		if err := verifyRecoveryProcess(pid, entry); err != nil {
			continue
		}
		ticks, err := readProcStartTicks(pid)
		if err != nil {
			continue
		}
		if foundPID != 0 {
			return 0, 0, errors.New("multiple processes have the same recovery marker")
		}
		foundPID, foundTicks = pid, ticks
	}
	if foundPID == 0 {
		return 0, 0, errors.New("launch intent has no verifiable matching process; refusing automatic restart")
	}
	return foundPID, foundTicks, nil
}

func verifyRecoveryProcess(pid int, entry recoveryEntry) error {
	if err := verifyExecutable(pid, entry.Executable, entry.Device, entry.Inode); err != nil {
		return err
	}
	if entry.Network == nil {
		return nil
	}
	if err := verifyProcessNetworkNamespace(pid, entry.Network); err != nil {
		return err
	}
	return verifyProcessNetworkCredentials(pid, entry.Network)
}

func verifyNetworkLaunchProcess(pid int, startTicks uint64, token string, record *networkRecovery) error {
	alive, err := verifyProcessIdentity(pid, startTicks, token)
	if err != nil {
		return err
	}
	if !alive {
		return os.ErrProcessDone
	}
	group, _, err := processGroup(pid)
	if err != nil {
		return err
	}
	if group != pid {
		return errors.New("gated native process does not lead its assigned process group")
	}
	if err := verifyProcessNetworkNamespace(pid, record); err != nil {
		return err
	}
	return verifyProcessNetworkCredentials(pid, record)
}

func verifyProcessNetworkNamespace(pid int, record *networkRecovery) error {
	if record == nil {
		return nil
	}
	procNamespace := filepath.Join("/proc", strconv.Itoa(pid), "ns", "net")
	device, inode, err := executableIdentity(procNamespace)
	if err != nil {
		return fmt.Errorf("inspect workload network namespace: %w", err)
	}
	if device != record.NamespaceDevice || inode != record.Evidence.NamespaceInode {
		return fmt.Errorf("workload network namespace differs from the verified provider: %w", network.ErrIdentityMismatch)
	}
	return nil
}

func verifyProcessNetworkCredentials(pid int, record *networkRecovery) error {
	if record == nil {
		return nil
	}
	status, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return fmt.Errorf("inspect workload credentials: %w", err)
	}
	// Verify all user/group IDs, supplementary groups, and capability sets.
	uid, gid := strconv.FormatUint(uint64(record.UID), 10), strconv.FormatUint(uint64(record.GID), 10)
	want := map[string]string{
		"Uid":    strings.Join([]string{uid, uid, uid, uid}, " "),
		"Gid":    strings.Join([]string{gid, gid, gid, gid}, " "),
		"Groups": "", "NoNewPrivs": "1",
		"CapInh": "0000000000000000", "CapPrm": "0000000000000000",
		"CapEff": "0000000000000000", "CapBnd": "0000000000000000", "CapAmb": "0000000000000000",
	}
	for _, line := range strings.Split(string(status), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		expected, checked := want[key]
		if !checked {
			continue
		}
		if strings.Join(strings.Fields(value), " ") != expected {
			return fmt.Errorf("workload privilege check failed for %s: %w", key, network.ErrIdentityMismatch)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		return errors.New("cannot confirm all workload credentials and capability sets")
	}
	return nil
}

func verifyExecutable(pid int, expected string, device, inode uint64) error {
	actualPath := filepath.Join("/proc", strconv.Itoa(pid), "exe")
	processInfo, err := os.Stat(actualPath)
	if err != nil {
		return fmt.Errorf("stat process executable: %w", err)
	}
	processStat, ok := processInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(processStat.Dev) != device || processStat.Ino != inode {
		return errors.New("process executable file identity does not match the launched artifact")
	}
	artifactInfo, err := os.Stat(expected)
	if err != nil {
		return fmt.Errorf("stat expected executable: %w", err)
	}
	artifactStat, ok := artifactInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(artifactStat.Dev) != device || artifactStat.Ino != inode {
		return errors.New("executable path no longer refers to the launched artifact")
	}
	return nil
}
