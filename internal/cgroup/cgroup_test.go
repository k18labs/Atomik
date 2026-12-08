package cgroup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeFS struct {
	controls map[string]string
	writes   map[string]string
	failPath string
}

func newFakeFS(t *testing.T) (*fakeFS, string) {
	t.Helper()
	root := t.TempDir()
	f := &fakeFS{controls: map[string]string{}, writes: map[string]string{}}
	for _, control := range []string{"cgroup.controllers", "cgroup.subtree_control"} {
		if err := os.WriteFile(filepath.Join(root, control), []byte("cpu memory pids"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f, root
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	if value, ok := f.controls[path]; ok {
		return []byte(value), nil
	}
	return os.ReadFile(path)
}

func (f *fakeFS) ReadControlAt(dir *os.File, name string) ([]byte, error) {
	return f.ReadFile(filepath.Join(dir.Name(), name))
}

func (f *fakeFS) Mkdir(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	f.controls[filepath.Join(path, "cgroup.kill")] = "0"
	f.controls[filepath.Join(path, "cgroup.procs")] = ""
	f.controls[filepath.Join(path, "cpu.max")] = "max 100000"
	f.controls[filepath.Join(path, "memory.max")] = "max"
	f.controls[filepath.Join(path, "pids.max")] = "max"
	return nil
}

func (f *fakeFS) WriteControl(path, value string) error {
	if f.failPath == filepath.Base(path) {
		return errors.New("injected control write failure")
	}
	if _, ok := f.controls[path]; !ok {
		return os.ErrNotExist
	}
	f.writes[path] = value
	if filepath.Base(path) == "cgroup.kill" && value == "1" {
		f.controls[filepath.Join(filepath.Dir(path), "cgroup.procs")] = ""
	}
	return nil
}

func (f *fakeFS) WriteControlAt(dir *os.File, name, value string) error {
	return f.WriteControl(filepath.Join(dir.Name(), name), value)
}

func (f *fakeFS) OpenDir(path string) (*os.File, error) { return os.Open(path) }

func (f *fakeFS) Remove(path string) error {
	if strings.TrimSpace(f.controls[filepath.Join(path, "cgroup.procs")]) != "" {
		return errors.New("cgroup is busy")
	}
	for control := range f.controls {
		if filepath.Dir(control) == path {
			delete(f.controls, control)
		}
	}
	return os.Remove(path)
}

func TestProbeChecksDelegatedControllersAndRemovesDisposableGroup(t *testing.T) {
	fs, root := newFakeFS(t)
	if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("cpu memory"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Probe(root, fs); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "pids") {
		t.Fatalf("Probe() error = %v, want unavailable pids controller", err)
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+cpu +memory +pids"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Probe(root, fs); err != nil {
		t.Fatalf("Probe() with delegated v2 controllers: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("Probe() left cgroup artifacts behind: %#v", entries)
	}
}

func TestCreateWritesLimitsBeforeReturningCgroupFD(t *testing.T) {
	fs, root := newFakeFS(t)
	group, err := Create(root, "0123456789abcdef0123456789abcdef", Limits{CPUMilli: 250, MemoryBytes: 64 << 20, PIDs: 32}, fs)
	if err != nil {
		t.Fatal(err)
	}
	defer group.Remove()
	if group.FD() == ^uintptr(0) {
		t.Fatal("Create() did not open the cgroup directory")
	}
	wants := map[string]string{
		filepath.Join(group.path, "cpu.max"):    "25000 100000",
		filepath.Join(group.path, "memory.max"): "67108864",
		filepath.Join(group.path, "pids.max"):   "32",
	}
	for path, want := range wants {
		if got := fs.writes[path]; got != want {
			t.Errorf("write %s = %q, want %q", filepath.Base(path), got, want)
		}
	}
}

func TestRemoveRequiresEmptyCgroupAndKillClearsMembers(t *testing.T) {
	fs, root := newFakeFS(t)
	group, err := Create(root, "fedcba9876543210fedcba9876543210", Limits{PIDs: 4}, fs)
	if err != nil {
		t.Fatal(err)
	}
	fs.controls[filepath.Join(group.path, "cgroup.procs")] = "1234\n"
	if err := group.Remove(); err == nil {
		t.Fatal("Remove() unexpectedly removed a nonempty group")
	}
	if err := group.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := group.Remove(); err != nil {
		t.Fatalf("Remove() after cgroup.kill: %v", err)
	}
}

func TestCreateCleansUpAfterControlWriteFailure(t *testing.T) {
	fs, root := newFakeFS(t)
	fs.failPath = "memory.max"
	if _, err := Create(root, "00112233445566778899aabbccddeeff", Limits{CPUMilli: 100, MemoryBytes: 1 << 20}, fs); err == nil {
		t.Fatal("Create() unexpectedly succeeded after injected write failure")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("failed Create() left cgroup artifacts behind: %#v", entries)
	}
}
