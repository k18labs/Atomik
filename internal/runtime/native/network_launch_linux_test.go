//go:build linux

package native

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
	"golang.org/x/sys/unix"
)

func TestNetworkLaunchRequiresDedicatedCredentials(t *testing.T) {
	dir := t.TempDir()
	r := New(WithRecoveryFile(filepath.Join(dir, "processes.json")))
	t.Cleanup(func() { _ = r.Close() })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	owner := WorkloadIdentity{AtomID: "native", Generation: 1, AssignmentID: "assignment", FencingEpoch: 2}
	spec := domain.AtomSpec{Runtime: domain.RuntimeNative, Artifact: self, Security: domain.SecurityContract{Isolation: domain.IsolationTrusted, NetworkRequired: true}}
	if _, err := r.Prepare(context.Background(), spec); !errors.Is(err, ErrUnsupportedPolicy) {
		t.Fatalf("unbacked preparation error = %v", err)
	}
	prepared, err := r.PrepareInNetwork(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartOwned(context.Background(), prepared, owner); !errors.Is(err, ErrUnsupportedPolicy) {
		t.Fatalf("unbacked start error = %v", err)
	}
	proof := networkLaunchEvidence(owner, 123)
	target := namespaceLaunchTarget{"/proc/self/ns/net", "/etc/resolv.conf"}
	if _, err := r.StartOwnedInNetwork(context.Background(), prepared, owner, NetworkLaunch{Target: target, Evidence: proof, UID: 0, GID: 1234}); !errors.Is(err, ErrUnsupportedPolicy) {
		t.Fatalf("root workload launch error = %v", err)
	}
}

func TestNetworkLaunchCommandRetainsCgroupAndProcessGroup(t *testing.T) {
	cmd := exec.Command("/proc/self/exe")
	configureCommand(cmd)
	configureCgroupCommand(cmd, 27)
	configureNetworkCommand(cmd)
	if !cmd.SysProcAttr.Setpgid || !cmd.SysProcAttr.UseCgroupFD || cmd.SysProcAttr.CgroupFD != 27 {
		t.Fatalf("network launcher discarded process-group or cgroup policy: %+v", cmd.SysProcAttr)
	}
	const required = unix.CLONE_NEWNS | unix.CLONE_NEWNET
	if cmd.SysProcAttr.Cloneflags&required != required {
		t.Fatalf("launcher lacks isolated pre-exec network/mount namespaces: %+v", cmd.SysProcAttr)
	}
}

func TestNetworkLaunchRejectsForeignNamespaceEvidence(t *testing.T) {
	ns, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	_, inode, err := executableFileIdentity(ns)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyNamespaceDescriptor(ns, inode+1); !errors.Is(err, network.ErrIdentityMismatch) {
		t.Fatalf("mismatched provider namespace was accepted: %v", err)
	}
}

func TestRecoveryRejectsMismatchedProcessNetworkNamespace(t *testing.T) {
	owner := WorkloadIdentity{AtomID: "native", Generation: 1, AssignmentID: "assignment", FencingEpoch: 2}
	path := "/proc/self/ns/net"
	device, inode, err := executableIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	record := networkRecovery{Evidence: networkLaunchEvidence(owner, inode+1), NamespaceDevice: device, UID: 1234, GID: 1234}
	if err := verifyProcessNetworkNamespace(os.Getpid(), &record); !errors.Is(err, network.ErrIdentityMismatch) {
		t.Fatalf("wrong process namespace was accepted: %v", err)
	}
}

func TestNetworkEvidenceRefreshPersistsWithoutRebindingWorkload(t *testing.T) {
	registry := filepath.Join(t.TempDir(), "processes.json")
	r := New(WithRecoveryFile(registry))
	handle := Handle{ID: "recorded-workload"}
	owner := WorkloadIdentity{AtomID: "native", Generation: 1, AssignmentID: "assignment", FencingEpoch: 2}
	proof := networkLaunchEvidence(owner, 23)
	r.recovery[handle.ID] = recoveryEntry{
		Owner: owner, HandleID: handle.ID, Token: strings.Repeat("a", 64), Executable: "/program",
		Device: 1, Inode: 17, StartedAt: time.Now(),
		Network: &networkRecovery{Evidence: proof, NamespaceDevice: 7, UID: 1234, GID: 1234},
	}
	r.processes[handle.ID] = &processRecord{done: make(chan struct{})}
	next := proof
	next.ViewVersion++
	next.VerifiedAt = time.Now().UTC()
	if err := r.UpdateNetworkEvidence(context.Background(), handle, next); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]network.Evidence{
		"stale view": proof,
		"foreign namespace": func() network.Evidence {
			f := next
			f.NamespaceInode++
			return f
		}(),
		"changed same-version policy": func() network.Evidence {
			f := next
			f.PolicyDigest = "sha256:" + strings.Repeat("b", 64)
			return f
		}(),
	} {
		if err := r.UpdateNetworkEvidence(context.Background(), handle, invalid); !errors.Is(err, network.ErrIdentityMismatch) {
			t.Fatalf("%s update returned %v", name, err)
		}
	}
	loaded := New(WithRecoveryFile(registry))
	if err := loaded.loadRecoveryLocked(); err != nil {
		t.Fatal(err)
	}
	state := loaded.recovery[handle.ID].Network
	if state == nil || !state.Evidence.Equal(next) || state.NamespaceDevice != 7 || state.UID != 1234 || state.GID != 1234 {
		t.Fatalf("reloaded process network state = %+v", state)
	}
}

func TestNetworkLauncherCancellationDoesNotReleaseReadyProcess(t *testing.T) {
	parent, child := net.Pipe()
	defer child.Close()
	l := &networkLauncher{control: parent, request: launcherRequest{Nonce: "test-authenticated-ready"}}
	defer l.close()
	grantResult := make(chan error, 1)
	go func() {
		var request launcherRequest
		if err := readLauncherFrame(child, &request); err != nil {
			grantResult <- err
			return
		}
		if err := writeLauncherFrame(child, launcherResponse{Nonce: request.Nonce}); err != nil {
			grantResult <- err
			return
		}
		var grant string
		grantResult <- readLauncherFrame(child, &grant)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := l.release(ctx, func() error {
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled release error = %v", err)
	}
	select {
	case err := <-grantResult:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("cancelled launcher received a grant or invalid state: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled launcher did not close its control socket")
	}
}

func TestNetworkLauncherRejectsMismatchedReadyChallenge(t *testing.T) {
	parent, child := net.Pipe()
	defer child.Close()
	l := &networkLauncher{control: parent, request: launcherRequest{Nonce: "expected-challenge"}}
	defer l.close()
	go func() {
		var request launcherRequest
		if readLauncherFrame(child, &request) == nil {
			_ = writeLauncherFrame(child, launcherResponse{Nonce: "different-challenge"})
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := l.release(ctx, func() error { t.Error("unverified child reached the launch gate"); return nil }); err == nil {
		t.Fatal("launcher trusted a different readiness challenge")
	}
}

func TestResolverMountRejectsReplacementOfPinnedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolver")
	if err := os.WriteFile(path, []byte("nameserver 169.254.1.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	// A substituted path has a different identity even if its bytes match.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("nameserver 169.254.1.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if replacement, err := reopenResolverInMountNamespace(source); err == nil {
		replacement.Close()
		t.Fatal("resolver mount accepted a replacement for the descriptor's file")
	}
}

func TestNetworkLauncherExecutesPinnedDescriptorAfterPathReplacement(t *testing.T) {
	const mode = "ATOMIK_TEST_NETWORK_PINNED_ARTIFACT"
	switch os.Getenv(mode) {
	case "launcher":
		err := execNetworkArtifact(launcherRequest{
			Argv: []string{"pinned-artifact", "-test.run=^TestNetworkLauncherExecutesPinnedDescriptorAfterPathReplacement$"},
			Env:  []string{mode + "=workload"},
		})
		t.Fatalf("execute inherited workload descriptor: %v", err)
	case "workload":
		fmt.Println("pinned-workload-executed")
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "workload")
	if err := os.WriteFile(path, contents, 0755); err != nil {
		t.Fatal(err)
	}
	artifact, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer artifact.Close()
	if err := os.Rename(path, path+".opened"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replaced executable path"), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestNetworkLauncherExecutesPinnedDescriptorAfterPathReplacement$")
	cmd.Env = []string{mode + "=launcher"}
	cmd.ExtraFiles = []*os.File{os.Stdin, os.Stdin, os.Stdin, artifact}
	output, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("pinned-workload-executed")) {
		t.Fatalf("pinned workload did not run: %v, output %q", err, output)
	}
}

func TestBondNativeLauncherEntersNamespaceAndDropsPrivileges(t *testing.T) {
	if os.Getenv("ATOMIK_TEST_BOND_NATIVE_WORKLOAD") == "1" {
		if err := verifyProcessNetworkCredentials(os.Getpid(), &networkRecovery{UID: 65534, GID: 65534}); err != nil {
			t.Fatal(err)
		}
		_, inode, err := executableIdentity("/proc/self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		expected := os.Getenv("ATOMIK_TEST_BOND_NATIVE_INODE")
		if fmt.Sprint(inode) != expected {
			t.Fatalf("artifact entered namespace %d, expected %s", inode, expected)
		}
		resolver, err := os.ReadFile("/etc/resolv.conf")
		if err != nil || string(resolver) != "nameserver 169.254.1.2\n" {
			t.Fatalf("artifact resolver: %q, err %v", resolver, err)
		}
		fmt.Println("verified-workload-entry")
		time.Sleep(10 * time.Second)
		return
	}
	if os.Getenv("ATOMIK_NETWORK_INTEGRATION") != "1" {
		t.Skip("set ATOMIK_NETWORK_INTEGRATION=1 on a privileged Linux runner")
	}
	if os.Geteuid() != 0 {
		t.Skip("privileged native launcher integration requires root")
	}
	ns, err := openTestNetworkNamespace()
	if errors.Is(err, unix.EPERM) {
		t.Skip("privileged native launcher integration requires CAP_SYS_ADMIN")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	_, inode, err := executableFileIdentity(ns)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	resolver := filepath.Join(dir, "resolver")
	if err := os.WriteFile(resolver, []byte("nameserver 169.254.1.2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hostResolver, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(dir, "processes.json")
	r := New(WithRecoveryFile(registry))
	t.Cleanup(func() { _ = r.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	prepared, err := r.PrepareInNetwork(ctx, domain.AtomSpec{
		Runtime: domain.RuntimeNative, Artifact: os.Args[0], Args: []string{"-test.run=^TestBondNativeLauncherEntersNamespaceAndDropsPrivileges$"},
		Environment: map[string]string{"ATOMIK_TEST_BOND_NATIVE_WORKLOAD": "1", "ATOMIK_TEST_BOND_NATIVE_INODE": fmt.Sprint(inode)},
		Security:    domain.SecurityContract{Isolation: domain.IsolationTrusted, NetworkRequired: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := WorkloadIdentity{AtomID: "native", Generation: 1, AssignmentID: "assignment", FencingEpoch: 2}
	proof := networkLaunchEvidence(owner, inode)
	launch := NetworkLaunch{Target: namespaceLaunchTarget{fmt.Sprintf("/proc/self/fd/%d", ns.Fd()), resolver}, Evidence: proof, UID: 65534, GID: 65534}
	handle, err := r.StartOwnedInNetwork(ctx, prepared, owner, launch)
	if err != nil {
		t.Fatal(err)
	}
	for {
		logs, err := r.Logs(ctx, handle)
		if err != nil {
			t.Fatalf("workload did not enter its namespace: %v, stdout %q, stderr %q", err, logs.Stdout, logs.Stderr)
		}
		if strings.Contains(logs.Stdout, "verified-workload-entry") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	after, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Equal(after, hostResolver) {
		t.Fatalf("host resolver changed during workload launch: %v", err)
	}
	updatedProof := proof
	updatedProof.ViewVersion++
	updatedProof.VerifiedAt = time.Now().UTC()
	if err := r.UpdateNetworkEvidence(ctx, handle, updatedProof); err != nil {
		t.Fatal(err)
	}
	if err := r.UpdateNetworkEvidence(ctx, handle, proof); !errors.Is(err, network.ErrIdentityMismatch) {
		t.Fatalf("accepted stale provider evidence: %v", err)
	}
	restarted := New(WithRecoveryFile(registry))
	t.Cleanup(func() { _ = restarted.Close() })
	recovered, err := restarted.Recover(ctx)
	if err != nil || len(recovered) != 1 || recovered[0].Unknown != "" || recovered[0].NetworkEvidence == nil || !recovered[0].NetworkEvidence.Equal(updatedProof) {
		t.Fatalf("workload namespace evidence not recovered: %+v, err %v", recovered, err)
	}
}

func openTestNetworkNamespace() (*os.File, error) {
	type result struct {
		file *os.File
		err  error
	}
	resultCh := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		original, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			runtime.UnlockOSThread()
			resultCh <- result{err: err}
			return
		}
		defer original.Close()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			resultCh <- result{err: err}
			return
		}
		target, err := os.Open("/proc/thread-self/ns/net")
		if restore := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); restore != nil {
			if target != nil {
				_ = target.Close()
			}
			resultCh <- result{err: fmt.Errorf("restore test network namespace: %v", restore)}
			return
		}
		runtime.UnlockOSThread()
		resultCh <- result{file: target, err: err}
	}()
	value := <-resultCh
	return value.file, value.err
}

func networkLaunchEvidence(owner WorkloadIdentity, inode uint64) network.Evidence {
	return network.Evidence{
		ProviderVersion: network.SupportedBondProviderVersion,
		Identity:        network.AssignmentIdentity{AtomID: owner.AtomID, Generation: owner.Generation, Replica: owner.Replica, AssignmentID: owner.AssignmentID, FencingEpoch: owner.FencingEpoch},
		NamespaceInode:  inode,
		WorkloadAddress: netip.MustParseAddr("10.40.0.4"),
		OverlayAddress:  netip.MustParseAddr("10.40.0.4"),
		PolicyDigest:    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ViewVersion:     1,
		VerifiedAt:      time.Now().UTC(),
	}
}

type namespaceLaunchTarget struct {
	namespace string
	resolver  string
}

func (t namespaceLaunchTarget) OpenNamespace() (*os.File, error)      { return os.Open(t.namespace) }
func (t namespaceLaunchTarget) OpenResolverConfig() (*os.File, error) { return os.Open(t.resolver) }
