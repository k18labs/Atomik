// Package cgroup manages per-process cgroup v2 groups. It does not create or
// enable controllers outside the delegated root supplied by the operator.
package cgroup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var ErrUnavailable = errors.New("cgroup v2 resource limits are unavailable")

type Limits struct {
	CPUMilli    int64
	MemoryBytes int64
	PIDs        int64
}

type FS interface {
	ReadFile(string) ([]byte, error)
	ReadControlAt(*os.File, string) ([]byte, error)
	Mkdir(string, os.FileMode) error
	WriteControl(string, string) error
	WriteControlAt(*os.File, string, string) error
	OpenDir(string) (*os.File, error)
	Remove(string) error
}

type osFS struct{}

func (osFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }
func (osFS) ReadControlAt(dir *os.File, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("/proc/self/fd", strconv.Itoa(int(dir.Fd())), name))
}
func (osFS) Mkdir(path string, mode os.FileMode) error { return os.Mkdir(path, mode) }
func (osFS) OpenDir(path string) (*os.File, error)     { return os.Open(path) }
func (osFS) Remove(path string) error                  { return os.Remove(path) }
func (osFS) WriteControl(path, value string) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString(value)
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}
func (osFS) WriteControlAt(dir *os.File, name, value string) error {
	file, err := os.OpenFile(filepath.Join("/proc/self/fd", strconv.Itoa(int(dir.Fd())), name), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.WriteString(value)
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}

type Group struct {
	fs   FS
	path string
	file *os.File
}

func (g *Group) FD() uintptr {
	if g == nil || g.file == nil {
		return ^uintptr(0)
	}
	return g.file.Fd()
}

func (g *Group) CloseFD() error {
	if g == nil || g.file == nil {
		return nil
	}
	err := g.file.Close()
	g.file = nil
	return err
}

func (g *Group) Kill() error {
	if g == nil {
		return nil
	}
	if err := g.fs.WriteControlAt(g.file, "cgroup.kill", "1"); err != nil {
		return fmt.Errorf("kill cgroup members: %w", err)
	}
	return nil
}

func (g *Group) Empty() (bool, error) {
	if g == nil {
		return true, nil
	}
	data, err := g.fs.ReadControlAt(g.file, "cgroup.procs")
	if err != nil {
		return false, fmt.Errorf("read cgroup members: %w", err)
	}
	return len(strings.Fields(string(data))) == 0, nil
}

func (g *Group) WaitEmpty(ctx context.Context) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		empty, err := g.Empty()
		if err != nil {
			return err
		}
		if empty {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (g *Group) Remove() error {
	if g == nil {
		return nil
	}
	empty, err := g.Empty()
	if err != nil {
		return err
	}
	if !empty {
		return fmt.Errorf("refusing to remove nonempty cgroup %q", g.path)
	}
	if runtime.GOOS == "windows" {
		if err := g.CloseFD(); err != nil {
			return fmt.Errorf("close cgroup directory: %w", err)
		}
	}
	if err := g.fs.Remove(g.path); err != nil {
		return fmt.Errorf("remove cgroup %q: %w", g.path, err)
	}
	if runtime.GOOS != "windows" {
		if err := g.CloseFD(); err != nil {
			return fmt.Errorf("close removed cgroup directory: %w", err)
		}
	}
	return nil
}

// Probe checks a configured delegated cgroup v2 root by creating, configuring,
// killing, and removing a disposable empty child. It never enables controllers.
func Probe(root string, fs FS) error {
	if fs == nil {
		fs = osFS{}
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return fmt.Errorf("%w: root must be a clean absolute path", ErrUnavailable)
	}
	for _, control := range []string{"cgroup.controllers", "cgroup.subtree_control"} {
		contents, err := fs.ReadFile(filepath.Join(root, control))
		if err != nil {
			return fmt.Errorf("%w: read %s: %v", ErrUnavailable, control, err)
		}
		available := controllerSet(string(contents))
		for _, required := range []string{"cpu", "memory", "pids"} {
			if !available[required] {
				return fmt.Errorf("%w: %s is not available in %q", ErrUnavailable, required, control)
			}
		}
	}
	id, err := randomID()
	if err != nil {
		return fmt.Errorf("%w: create probe identity: %v", ErrUnavailable, err)
	}
	group, err := Create(root, id, Limits{CPUMilli: 100, MemoryBytes: 1 << 20, PIDs: 2}, fs)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if err := group.Kill(); err != nil {
		_ = group.Remove()
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if err := group.Remove(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// Create makes a uniquely named child, applies all requested limits, and opens
// its directory for clone3(CLONE_INTO_CGROUP). Callers must close the fd and
// remove the group on every failure path.
func Create(root, id string, limits Limits, fs FS) (*Group, error) {
	if fs == nil {
		fs = osFS{}
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, fmt.Errorf("%w: root must be a clean absolute path", ErrUnavailable)
	}
	if len(id) != 32 {
		return nil, errors.New("cgroup ID must contain 32 lowercase hexadecimal characters")
	}
	if !isLowerHexID(id) {
		return nil, errors.New("cgroup ID must contain 32 lowercase hexadecimal characters")
	}
	if err := validateLimits(limits); err != nil {
		return nil, err
	}
	path := filepath.Join(root, "atomik-"+id)
	if err := fs.Mkdir(path, 0755); err != nil {
		return nil, fmt.Errorf("create cgroup: %w", err)
	}
	g := &Group{fs: fs, path: path}
	failed := func(err error) (*Group, error) {
		_ = g.CloseFD()
		_ = fs.Remove(path)
		return nil, err
	}
	if limits.CPUMilli > 0 {
		quota := limits.CPUMilli * 100
		if err := fs.WriteControl(filepath.Join(path, "cpu.max"), fmt.Sprintf("%d 100000", quota)); err != nil {
			return failed(fmt.Errorf("set CPU limit: %w", err))
		}
	}
	if limits.MemoryBytes > 0 {
		if err := fs.WriteControl(filepath.Join(path, "memory.max"), strconv.FormatInt(limits.MemoryBytes, 10)); err != nil {
			return failed(fmt.Errorf("set memory limit: %w", err))
		}
	}
	if limits.PIDs > 0 {
		if err := fs.WriteControl(filepath.Join(path, "pids.max"), strconv.FormatInt(limits.PIDs, 10)); err != nil {
			return failed(fmt.Errorf("set PID limit: %w", err))
		}
	}
	if _, err := fs.ReadFile(filepath.Join(path, "cgroup.kill")); err != nil {
		return failed(fmt.Errorf("cgroup.kill is required for safe cleanup: %w", err))
	}
	file, err := fs.OpenDir(path)
	if err != nil {
		return failed(fmt.Errorf("open cgroup directory: %w", err))
	}
	g.file = file
	return g, nil
}

// Adopt opens an existing Atomik cgroup after a daemon restart and verifies
// that the recorded process is still inside it.
func Adopt(root, id string, pid int, fs FS) (*Group, error) {
	if fs == nil {
		fs = osFS{}
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, fmt.Errorf("%w: root must be a clean absolute path", ErrUnavailable)
	}
	if !isLowerHexID(id) || pid <= 0 {
		return nil, errors.New("invalid cgroup recovery identity")
	}
	path := filepath.Join(root, "atomik-"+id)
	data, err := fs.ReadFile(filepath.Join(path, "cgroup.procs"))
	if err != nil {
		return nil, fmt.Errorf("read recovered cgroup members: %w", err)
	}
	found := false
	for _, value := range strings.Fields(string(data)) {
		member, parseErr := strconv.Atoi(value)
		if parseErr == nil && member == pid {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("recorded process %d is not in its expected cgroup", pid)
	}
	file, err := fs.OpenDir(path)
	if err != nil {
		return nil, fmt.Errorf("open recovered cgroup directory: %w", err)
	}
	opened, err := fs.ReadControlAt(file, "cgroup.procs")
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("verify opened recovered cgroup: %w", err)
	}
	openedPID := false
	for _, value := range strings.Fields(string(opened)) {
		member, parseErr := strconv.Atoi(value)
		if parseErr == nil && member == pid {
			openedPID = true
			break
		}
	}
	if !openedPID {
		_ = file.Close()
		return nil, fmt.Errorf("recorded process %d left its cgroup during recovery", pid)
	}
	return &Group{fs: fs, path: path, file: file}, nil
}

func isLowerHexID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, char := range id {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func validateLimits(l Limits) error {
	if l.CPUMilli < 0 || l.CPUMilli > math.MaxInt64/100 {
		return errors.New("CPU limit must be nonnegative and within quota range")
	}
	if l.MemoryBytes < 0 || l.PIDs < 0 {
		return errors.New("memory and PID limits must be nonnegative")
	}
	if l.CPUMilli == 0 && l.MemoryBytes == 0 && l.PIDs == 0 {
		return errors.New("at least one resource limit is required")
	}
	return nil
}

func controllerSet(value string) map[string]bool {
	set := make(map[string]bool)
	for _, item := range strings.Fields(value) {
		set[strings.TrimPrefix(item, "+")] = true
	}
	return set
}

func randomID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}
