//go:build linux

package native

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/k18labs/atomik/internal/network"
	"golang.org/x/sys/unix"
)

const (
	networkLauncherArgument = "--atomik-internal-network-launch"
	networkLaunchTimeout    = 10 * time.Second
	maxLauncherFrame        = 1 << 20
	maxResolverBytes        = 4096
	launcherSocketFD        = 3
	launcherNamespaceFD     = 4
	launcherResolverFD      = 5
	launcherArtifactFD      = 6
)

type launcherRequest struct {
	Nonce      string
	Argv       []string
	Env        []string
	WorkingDir string
	UID        uint32
	GID        uint32
	Inode      uint64
}

type launcherResponse struct {
	Nonce string
	Error string
}

type networkLauncher struct {
	control     net.Conn
	child       *os.File
	namespace   *os.File
	resolver    *os.File
	resolverDir string
	request     launcherRequest
}

func networkLaunchSupported() bool { return true }

func configureNetworkCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		configureCommand(cmd)
	}
	cmd.SysProcAttr.Cloneflags |= unix.CLONE_NEWNET | unix.CLONE_NEWNS
	cmd.SysProcAttr.Setpgid = true
	cmd.WaitDelay = 2 * time.Second
}

func prepareNetworkLauncher(ctx context.Context, cmd *exec.Cmd, launch NetworkLaunch, artifact *os.File) (*networkLauncher, *networkRecovery, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	// A dedicated UID is necessary to keep workloads from using the agent's
	// control sockets and private files even after capability removal.
	if os.Geteuid() != 0 || launch.UID == uint32(os.Getuid()) || launch.GID == uint32(os.Getegid()) || launch.GID == uint32(os.Getgid()) {
		return nil, nil, fmt.Errorf("native Bond launch requires a root agent and distinct workload credentials: %w", ErrUnsupportedPolicy)
	}
	var magic [4]byte
	if _, err := artifact.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return nil, nil, fmt.Errorf("native Bond launch requires a pinned Linux ELF executable: %w", ErrUnsupportedPolicy)
	}
	launcher := new(networkLauncher)
	ready := false
	defer func() {
		if !ready {
			launcher.close()
		}
	}()
	var err error
	launcher.namespace, err = launch.Target.OpenNamespace()
	if err != nil {
		return nil, nil, fmt.Errorf("open verified workload namespace: %w", err)
	}
	if err := verifyNamespaceDescriptor(launcher.namespace, launch.Evidence.NamespaceInode); err != nil {
		return nil, nil, err
	}
	nsDevice, inode, err := executableFileIdentity(launcher.namespace)
	if err != nil {
		return nil, nil, err
	}
	hostDevice, hostInode, err := executableIdentity("/proc/self/ns/net")
	if err != nil {
		return nil, nil, fmt.Errorf("inspect host network namespace: %w", err)
	}
	if nsDevice == hostDevice && inode == hostInode {
		return nil, nil, fmt.Errorf("provider returned the agent network namespace: %w", network.ErrIdentityMismatch)
	}
	resolver, err := launch.Target.OpenResolverConfig()
	if err != nil || resolver == nil {
		return nil, nil, fmt.Errorf("open verified workload resolver: %w", errors.Join(err, network.ErrUnavailable))
	}
	defer resolver.Close()
	launcher.resolverDir, launcher.resolver, err = copyResolverForWorkload(resolver)
	if err != nil {
		return nil, nil, err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("create private native launcher socket: %w", err)
	}
	parent := os.NewFile(uintptr(fds[0]), "native-launch-parent")
	defer parent.Close()
	launcher.child = os.NewFile(uintptr(fds[1]), "native-launch-child")
	launcher.control, err = net.FileConn(parent)
	if err != nil {
		return nil, nil, fmt.Errorf("open native launcher control connection: %w", err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, fmt.Errorf("create native launcher challenge: %w", err)
	}
	launcher.request = launcherRequest{
		Nonce: hex.EncodeToString(nonce[:]), Argv: cmd.Args, Env: cmd.Env, WorkingDir: cmd.Dir,
		UID: launch.UID, GID: launch.GID, Inode: inode,
	}
	// Only the trusted daemon runs with host privileges. Workload-controlled
	// arguments, environment, and working directory are applied after the drop.
	cmd.Path, cmd.Args, cmd.Dir = "/proc/self/exe", []string{"atomikd", networkLauncherArgument}, ""
	cmd.Env = nil
	for _, item := range launcher.request.Env {
		if strings.HasPrefix(item, "ATOMIK_RECOVERY_MARKER=") {
			cmd.Env = []string{item}
			break
		}
	}
	if cmd.Env == nil {
		return nil, nil, errors.New("missing gated native recovery marker")
	}
	cmd.ExtraFiles = []*os.File{launcher.child, launcher.namespace, launcher.resolver, artifact}
	configureNetworkCommand(cmd)
	ready = true
	return launcher, &networkRecovery{Evidence: launch.Evidence, NamespaceDevice: nsDevice, UID: launch.UID, GID: launch.GID}, nil
}

func verifyNamespaceDescriptor(ns *os.File, inode uint64) error {
	if ns == nil {
		return fmt.Errorf("missing network namespace descriptor: %w", network.ErrIdentityMismatch)
	}
	kind, err := unix.IoctlRetInt(int(ns.Fd()), unix.NS_GET_NSTYPE)
	if err != nil || kind != unix.CLONE_NEWNET {
		return fmt.Errorf("provider descriptor is not a network namespace: %w", errors.Join(network.ErrIdentityMismatch, err))
	}
	_, actual, err := executableFileIdentity(ns)
	if err != nil || inode == 0 || actual != inode {
		return fmt.Errorf("provider namespace inode differs from launch evidence: %w", errors.Join(network.ErrIdentityMismatch, err))
	}
	return nil
}

func copyResolverForWorkload(source *os.File) (string, *os.File, error) {
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, errors.Join(err, errors.New("provider resolver descriptor must refer to a regular file"))
	}
	contents, err := io.ReadAll(io.NewSectionReader(source, 0, maxResolverBytes+1))
	if err != nil || len(contents) == 0 || len(contents) > maxResolverBytes {
		return "", nil, errors.Join(err, errors.New("provider resolver configuration is empty or too large"))
	}
	dir, err := os.MkdirTemp("", "atomik-native-resolver-")
	if err != nil {
		return "", nil, err
	}
	// Keep the readable snapshot in a directory only the agent can access.
	// The child bind mounts the descriptor into its private mount namespace.
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, contents, 0444); err != nil {
		removeResolverCopy(dir)
		return "", nil, err
	}
	if err := os.Chmod(path, 0444); err != nil {
		removeResolverCopy(dir)
		return "", nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		removeResolverCopy(dir)
		return "", nil, err
	}
	return dir, file, nil
}

func removeResolverCopy(dir string) {
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, "resolv.conf"))
		_ = os.Remove(dir)
	}
}

func (l *networkLauncher) close() {
	if l.control != nil {
		_ = l.control.Close()
	}
	for _, file := range []*os.File{l.child, l.namespace, l.resolver} {
		if file != nil {
			_ = file.Close()
		}
	}
	removeResolverCopy(l.resolverDir)
}

func (l *networkLauncher) release(ctx context.Context, verify func() error) error {
	if l.child != nil {
		_ = l.child.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, networkLaunchTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := l.control.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = l.control.Close() })
	defer stop()
	// Report cancellation consistently even if closing the socket caused the
	// immediate IO error.
	err := l.exchange(ctx, verify)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (l *networkLauncher) exchange(ctx context.Context, verify func() error) error {
	if err := writeLauncherFrame(l.control, l.request); err != nil {
		return err
	}
	var reply launcherResponse
	if err := readLauncherFrame(l.control, &reply); err != nil {
		return fmt.Errorf("read gated native launcher readiness: %w", err)
	}
	if reply.Error != "" {
		return errors.New(reply.Error)
	}
	if reply.Nonce != l.request.Nonce {
		return errors.New("native launcher readiness challenge did not match")
	}
	if err := verify(); err != nil {
		return fmt.Errorf("verify gated native process: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := writeLauncherFrame(l.control, l.request.Nonce); err != nil {
		return err
	}
	// A successful exec closes the control descriptor. A failed exec reports
	// the error before the helper exits.
	reply = launcherResponse{}
	err := readLauncherFrame(l.control, &reply)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	if reply.Error == "" {
		return errors.New("unexpected response after native launch authorization")
	}
	return errors.New(reply.Error)
}

func writeLauncherFrame(w io.Writer, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(payload) > maxLauncherFrame {
		return errors.New("native launcher frame exceeds limit")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(payload)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func readLauncherFrame(r io.Reader, value any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxLauncherFrame {
		return errors.New("invalid native launcher frame size")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, value)
}

func init() {
	if len(os.Args) != 2 || os.Args[1] != networkLauncherArgument {
		return
	}
	// Initialization runs on the initial OS thread. Keep it there until exec
	// so the joined network namespace is that of the process group leader.
	runtime.LockOSThread()
	if err := runNetworkLauncher(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Atomik native network launcher: %v\n", err)
		os.Exit(126)
	}
	os.Exit(126)
}

func runNetworkLauncher() (result error) {
	peer, err := unix.GetsockoptUcred(launcherSocketFD, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Pid <= 0 || int(peer.Pid) != os.Getppid() || peer.Uid != 0 || os.Geteuid() != 0 {
		return errors.New("native launcher requires the trusted agent's private control socket")
	}
	socket := os.NewFile(launcherSocketFD, "native-launch-control")
	control, err := net.FileConn(socket)
	_ = socket.Close()
	if err != nil {
		return err
	}
	defer control.Close()
	if err := control.SetDeadline(time.Now().Add(networkLaunchTimeout)); err != nil {
		return err
	}
	var request launcherRequest
	defer func() {
		if result != nil {
			_ = writeLauncherFrame(control, launcherResponse{Nonce: request.Nonce, Error: result.Error()})
		}
	}()
	if err := readLauncherFrame(control, &request); err != nil {
		return err
	}
	if len(request.Nonce) != 64 || len(request.Argv) == 0 || !validNetworkCredentials(request.UID, request.GID) {
		return errors.New("invalid native launcher credentials or command metadata")
	}
	namespace := os.NewFile(launcherNamespaceFD, "verified-bond-namespace")
	if err := verifyNamespaceDescriptor(namespace, request.Inode); err != nil {
		return err
	}
	if err := unix.Setns(launcherNamespaceFD, unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("join verified Bond namespace: %w", err)
	}
	_ = namespace.Close()
	if err := bindWorkloadResolver(); err != nil {
		return err
	}
	if err := dropWorkloadCredentials(request.UID, request.GID); err != nil {
		return fmt.Errorf("drop native workload privileges: %w", err)
	}
	dir := request.WorkingDir
	if dir == "" {
		dir = "/"
	}
	if err := os.Chdir(dir); err != nil {
		return fmt.Errorf("enter workload working directory after dropping privileges: %w", err)
	}
	if err := writeLauncherFrame(control, launcherResponse{Nonce: request.Nonce}); err != nil {
		return err
	}
	var grant string
	if err := readLauncherFrame(control, &grant); err != nil {
		return err
	}
	if grant != request.Nonce {
		return errors.New("native launcher did not receive the matching release challenge")
	}
	return execNetworkArtifact(request)
}

func execNetworkArtifact(request launcherRequest) error {
	// Prevent any agent descriptors that missed CLOEXEC from carrying host
	// privileges into the workload. Keep them usable for the final exec and
	// error reporting until that exec succeeds.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("protect inherited native launcher descriptors: %w", err)
	}
	return unix.Exec("/proc/self/fd/"+strconv.Itoa(launcherArtifactFD), request.Argv, request.Env)
}

func bindWorkloadResolver() error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make workload mounts private: %w", err)
	}
	target := "/etc/resolv.conf"
	if info, err := os.Stat(target); err != nil || !info.Mode().IsRegular() {
		return errors.Join(err, errors.New("workload resolver mount target is not a regular file"))
	}
	// A descriptor opened before clone points to the parent mount, which Linux
	// will not bind into this namespace. Open through the child's copy of that
	// mount and compare the exact file identity with the pinned descriptor.
	pinned := os.NewFile(launcherResolverFD, "verified-resolver-snapshot")
	defer pinned.Close()
	file, err := reopenResolverInMountNamespace(pinned)
	if err != nil {
		return err
	}
	defer file.Close()
	source := "/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10)
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind provider resolver into the workload: %w", err)
	}
	if err := unix.Mount("", target, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("make workload resolver read-only: %w", err)
	}
	return nil
}

func reopenResolverInMountNamespace(pinned *os.File) (*os.File, error) {
	path, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(pinned.Fd()), 10))
	if err != nil {
		return nil, fmt.Errorf("locate pinned resolver snapshot: %w", err)
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("provider resolver snapshot has no absolute path")
	}
	original, err := pinned.Stat()
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open pinned resolver in workload mount namespace: %w", err)
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(original, actual) || !actual.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.Join(err, errors.New("resolver snapshot does not match the pinned descriptor"))
	}
	return file, nil
}

func dropWorkloadCredentials(uid, gid uint32) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	// The kernel returns EINVAL past its last capability. Iterate through the
	// kernel's capabilities rather than depending on the compiled headers.
	for capability := uintptr(0); ; capability++ {
		if _, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, capability, 0, 0, 0); errors.Is(err, unix.EINVAL) {
			break
		} else if err != nil {
			return err
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, capability, 0, 0, 0); err != nil {
			return err
		}
	}
	if err := unix.Setgroups(nil); err != nil {
		return err
	}
	if err := unix.Setresgid(int(gid), int(gid), int(gid)); err != nil {
		return err
	}
	if err := unix.Setresuid(int(uid), int(uid), int(uid)); err != nil {
		return err
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	capabilities := [2]unix.CapUserData{}
	return unix.Capset(&header, &capabilities[0])
}
