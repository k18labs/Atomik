package oci

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

type fakeRecord struct {
	Calls      [][]string               `json:"calls"`
	Containers map[string]fakeContainer `json:"containers"`
}

type fakeContainer struct {
	State  string            `json:"state"`
	Labels map[string]string `json:"labels"`
}

var fakeEngine string

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("", "atomik-oci-tests-")
	if err != nil {
		panic(err)
	}
	fakeEngine = filepath.Join(root, "fake-engine")
	if os.PathSeparator == '\\' {
		fakeEngine += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", fakeEngine, "./testdata/fakeengine")
	if output, err := cmd.CombinedOutput(); err != nil {
		panic(string(output) + "\n" + err.Error())
	}
	code := m.Run()
	_ = os.RemoveAll(root)
	os.Exit(code)
}

func ociSpec() domain.AtomSpec {
	digest := "sha256:" + strings.Repeat("a", 64)
	return domain.AtomSpec{
		SchemaVersion: 1, Name: "worker", Namespace: "default", Runtime: domain.RuntimeOCI,
		Artifact: "registry.example/team/worker@" + digest, Digest: digest, Replicas: 1,
		Security:    domain.SecurityContract{Isolation: domain.IsolationRestricted},
		Resources:   domain.ResourceRequest{Limits: &domain.ResourceLimits{CPUMilli: 1500, MemoryBytes: 64 << 20, PIDs: 32}},
		Environment: map[string]string{"ZED": "last", "ALPHA": "first"},
		WorkingDir:  "/srv", Args: []string{"--privileged", "$(unsafe); `text`"},
	}
}

func newFake(t *testing.T) (*Runtime, string) {
	t.Helper()
	statePath := filepath.Join(t.TempDir(), "engine.json")
	t.Setenv("ATOMIK_OCI_FAKE_STATE", statePath)
	r, err := NewWithEngine(fakeEngine)
	if err != nil {
		t.Fatal(err)
	}
	return r, statePath
}

func newRecoveryFake(t *testing.T) (*Runtime, string, string) {
	t.Helper()
	root := t.TempDir()
	statePath := filepath.Join(root, "engine.json")
	t.Setenv("ATOMIK_OCI_FAKE_STATE", statePath)
	recoveryPath := filepath.Join(root, "private", "containers.json")
	r, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	return r, statePath, recoveryPath
}

func newVolumeFake(t *testing.T, root, recoveryPath string) *Runtime {
	t.Helper()
	t.Setenv("ATOMIK_OCI_FAKE_STATE", filepath.Join(t.TempDir(), "engine.json"))
	r, err := NewWithEngineRecoveryAndVolumeRoot(fakeEngine, recoveryPath, root)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func readFake(t *testing.T, path string) fakeRecord {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record fakeRecord
	if err := json.Unmarshal(b, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestOCIRuntimeLifecycleUsesSafeArgumentArraysAndHardLimits(t *testing.T) {
	r, path := newFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	handle, err := r.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(handle.ID, "atomik-") {
		t.Fatalf("unexpected opaque handle: %q", handle.ID)
	}
	record := readFake(t, path)
	if len(record.Calls) != 2 || record.Calls[0][0] != "create" || record.Calls[1][0] != "start" {
		t.Fatalf("calls: %#v", record.Calls)
	}
	create := record.Calls[0]
	containsPair := func(wantA, wantB string) bool {
		for i := 0; i+1 < len(create); i++ {
			if create[i] == wantA && create[i+1] == wantB {
				return true
			}
		}
		return false
	}
	for _, pair := range [][2]string{{"--read-only", "--cap-drop"}, {"ALL", "--security-opt"}, {"none", "--workdir"}, {"/srv", "--env"}, {"ALPHA=first", "--env"}, {"ZED=last", "--cpus"}, {"1.500", "--memory"}, {"67108864", "--pids-limit"}, {"32", "registry.example/team/worker@" + ociSpec().Digest}} {
		if !containsPair(pair[0], pair[1]) {
			t.Errorf("create arguments missing ordered pair %q %q: %v", pair[0], pair[1], create)
		}
	}
	if !containsPair("--network", "none") {
		t.Fatalf("OCI container did not receive the no-network default: %v", create)
	}
	if create[len(create)-3] != "registry.example/team/worker@"+ociSpec().Digest || !reflect.DeepEqual(create[len(create)-2:], []string{"--privileged", "$(unsafe); `text`"}) {
		t.Fatalf("image/command arguments were changed or interpreted: %v", create)
	}
	status, err := r.Inspect(context.Background(), handle)
	if err != nil || status.State != ProcessRunning {
		t.Fatalf("inspect running: %#v %v", status, err)
	}
	logs, err := r.LogStreams(context.Background(), handle)
	if err != nil {
		t.Fatalf("read OCI logs: %v", err)
	}
	if logs.Stdout != "fake workload output\n" || logs.Stderr != "fake workload error\n" {
		t.Fatalf("OCI stdout/stderr logs = %#v", logs)
	}
	combinedReader, err := r.Logs(context.Background(), handle)
	if err != nil {
		t.Fatalf("read combined OCI logs: %v", err)
	}
	combined, err := io.ReadAll(combinedReader)
	_ = combinedReader.Close()
	if err != nil || string(combined) != "fake workload output\n[stderr]\nfake workload error\n" {
		t.Fatalf("combined OCI logs = %q, error = %v", combined, err)
	}
	if err := r.Stop(context.Background(), handle, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	status, err = r.Inspect(context.Background(), handle)
	if err != nil || status.State != ProcessExited {
		t.Fatalf("inspect stopped: %#v %v", status, err)
	}
	if err := r.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Inspect(context.Background(), handle); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("cleaned handle was retained: %v", err)
	}
}

func TestOCILocalVolumeMountPersistsAcrossCleanupAndRestart(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("persistent local OCI volumes require Linux no-follow directory resolution")
	}
	root := filepath.Join(t.TempDir(), "volume-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	recovery := filepath.Join(t.TempDir(), "daemon", "containers.json")
	r := newVolumeFake(t, root, recovery)
	spec := ociSpec()
	spec.Volumes = []domain.VolumeClaim{{Name: "data", MountPath: "/var/lib/app"}}
	spec.RuntimeOwnerID = "12345678-1234-1234-1234-123456789abc"
	prepared, err := r.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.mounts) != 1 {
		t.Fatalf("prepared mounts=%#v, want one", prepared.mounts)
	}
	claimPath := prepared.mounts[0].source
	if err := os.WriteFile(filepath.Join(claimPath, "keep.txt"), []byte("persistent"), 0o600); err != nil {
		t.Fatal(err)
	}
	handle, err := r.StartOwned(context.Background(), prepared, OwnerIdentity{AtomID: "atom-123", Generation: 1, Replica: 0})
	if err != nil {
		t.Fatal(err)
	}
	create := readFake(t, filepath.Join(filepath.Dir(os.Getenv("ATOMIK_OCI_FAKE_STATE")), "engine.json")).Calls[0]
	foundMount := false
	for i := 0; i+1 < len(create); i++ {
		if create[i] == "--mount" && create[i+1] == "type=bind,source="+claimPath+",target=/var/lib/app,rw" {
			foundMount = true
		}
	}
	if !foundMount {
		t.Fatalf("OCI create did not include persistent mount: %v", create)
	}
	if err := r.Stop(context.Background(), handle, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Cleanup(context.Background(), handle); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := newVolumeFake(t, root, recovery)
	restartedSpec, err := restarted.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := restartedSpec.mounts[0].source; got != claimPath {
		t.Fatalf("claim path changed after restart: got %q want %q", got, claimPath)
	}
	renamedSpec := spec
	renamedSpec.Name = "renamed-worker"
	renamedSpec.Namespace = "renamed-namespace"
	renamed, err := restarted.Prepare(context.Background(), renamedSpec)
	if err != nil {
		t.Fatal(err)
	}
	if got := renamed.mounts[0].source; got != claimPath {
		t.Fatalf("claim path changed after atom rename: got %q want %q", got, claimPath)
	}
	contents, err := os.ReadFile(filepath.Join(claimPath, "keep.txt"))
	if err != nil || string(contents) != "persistent" {
		t.Fatalf("persistent claim data was removed or changed: %q, %v", contents, err)
	}
}

func TestOCIVolumeRootAndClaimRejectSymlinks(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Linux no-follow directory resolution is not available on Windows")
	}
	base := t.TempDir()
	actualRoot := filepath.Join(base, "actual")
	if err := os.Mkdir(actualRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	rootLink := filepath.Join(base, "root-link")
	if err := os.Symlink(actualRoot, rootLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	recovery := filepath.Join(t.TempDir(), "daemon", "containers.json")
	t.Setenv("ATOMIK_OCI_FAKE_STATE", filepath.Join(t.TempDir(), "engine.json"))
	if _, err := NewWithEngineRecoveryAndVolumeRoot(fakeEngine, recovery, rootLink); err == nil {
		t.Fatal("symlinked volume root was accepted")
	}
	r := newVolumeFake(t, actualRoot, filepath.Join(t.TempDir(), "daemon", "containers.json"))
	ownerID := "12345678-1234-1234-1234-123456789abc"
	if err := os.Mkdir(filepath.Join(actualRoot, "owners"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(actualRoot, "owners", ownerID), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(actualRoot, "owners", ownerID, "data")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	spec := ociSpec()
	spec.Volumes = []domain.VolumeClaim{{Name: "data", MountPath: "/var/lib/app"}}
	spec.RuntimeOwnerID = ownerID
	if _, err := r.Prepare(context.Background(), spec); err == nil {
		t.Fatal("symlinked claim directory was accepted")
	}
}

func TestOCIVolumeRootRejectsSpecialModeBits(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Linux no-follow directory resolution is not available on Windows")
	}
	root := filepath.Join(t.TempDir(), "volumes")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if rootInfo.Mode()&os.ModeSticky == 0 {
		t.Fatal("test root did not retain the sticky bit")
	}
	if _, err := validateVolumeRoot(root); err == nil {
		t.Fatal("volume root validation accepted the sticky bit")
	}
	t.Setenv("ATOMIK_OCI_FAKE_STATE", filepath.Join(t.TempDir(), "engine.json"))
	recovery := filepath.Join(t.TempDir(), "daemon", "containers.json")
	if _, err := NewWithEngineRecoveryAndVolumeRoot(fakeEngine, recovery, root); err == nil {
		t.Fatal("volume root with sticky mode bit was accepted as exactly mode 0700")
	}
}

func TestOCIPrepareRejectsVolumesWithoutConfiguredRoot(t *testing.T) {
	r, _ := newFake(t)
	spec := ociSpec()
	spec.RuntimeOwnerID = "12345678-1234-1234-1234-123456789abc"
	spec.Volumes = []domain.VolumeClaim{{Name: "data", MountPath: "/var/lib/app"}}
	if _, err := r.Prepare(context.Background(), spec); err == nil || !strings.Contains(err.Error(), "operator-configured private volume root") {
		t.Fatalf("volume prepare without configured root should fail with guidance, got %v", err)
	}
	caps, err := r.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if caps.SupportsLocalVolumes {
		t.Fatal("OCI runtime advertised local volumes without a configured root")
	}
}

func TestOCIPrepareRequiresPinnedDigestAndRejectsUnsupportedRequirements(t *testing.T) {
	r, _ := newFake(t)
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
	}{
		{"wrong runtime", func(s *domain.AtomSpec) { s.Runtime = domain.RuntimeNative }},
		{"tag not digest pinned", func(s *domain.AtomSpec) { s.Artifact = "registry.example/team/worker:latest" }},
		{"digest mismatch", func(s *domain.AtomSpec) { s.Digest = "sha256:" + strings.Repeat("b", 64) }},
		{"signature", func(s *domain.AtomSpec) { s.Security.VerifySignature = true }},
		{"strong isolation", func(s *domain.AtomSpec) { s.Security.Isolation = domain.IsolationStrong }},
		{"privileged", func(s *domain.AtomSpec) { s.Security.Privileged = true }},
		{"required network", func(s *domain.AtomSpec) { s.Network.Required = true }},
		{"bond readiness policy", func(s *domain.AtomSpec) {
			s.Network.Bonds = []domain.Bond{{Source: "worker", Destination: "db", Protocol: "tcp", Ports: []uint16{5432}}}
		}},
		{"memory provider", func(s *domain.AtomSpec) { s.Security.MemoryRequired = true }},
		{"http health", func(s *domain.AtomSpec) { s.Health.Kind = "http" }},
		{"negative pids", func(s *domain.AtomSpec) { s.Resources.Limits = &domain.ResourceLimits{PIDs: -1} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := ociSpec()
			tc.mutate(&spec)
			if _, err := r.Prepare(context.Background(), spec); err == nil {
				t.Fatal("unsupported or invalid spec was accepted")
			}
		})
	}
}

func TestOCIAllowsOptionalUnsupportedProvidersWithoutGrantingNetwork(t *testing.T) {
	r, path := newFake(t)
	spec := ociSpec()
	spec.Network.Provider, spec.Network.Network, spec.Network.Public = "vnet", "production", true
	spec.Security.MemoryProvider = "memguard"
	prepared, err := r.Prepare(context.Background(), spec)
	if err != nil {
		t.Fatalf("optional unsupported provider intent prevented execution: %v", err)
	}
	if _, err := r.Start(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	record := readFake(t, path)
	create := record.Calls[0]
	for i := 0; i+1 < len(create); i++ {
		if create[i] == "--network" && create[i+1] != "none" {
			t.Fatalf("unsupported optional network intent enabled network access: %v", create)
		}
	}
	if !strings.Contains(strings.Join(create, " "), "--network none") {
		t.Fatalf("container did not remain network-isolated: %v", create)
	}
}

func TestOCIRuntimeCleansMalformedCreateOutputAndBoundsOutput(t *testing.T) {
	r, path := newFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "malformed")
	if _, err := r.Start(context.Background(), prepared); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected malformed container ID error, got %v", err)
	}
	record := readFake(t, path)
	if len(record.Calls) != 2 || record.Calls[1][0] != "rm" {
		t.Fatalf("malformed create was not cleaned: %#v", record.Calls)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "overflow")
	if _, err := r.Start(context.Background(), prepared); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("expected bounded output error, got %v", err)
	}
}

func TestOCIRuntimeRejectsMalformedInspectState(t *testing.T) {
	r, _ := newFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	handle, err := r.Start(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	// A forged handle cannot escape the runtime's locally generated name table.
	if _, err := r.Inspect(context.Background(), Handle{ID: "-f"}); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("accepted arbitrary handle: %v", err)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "malformed-inspect")
	if _, err := r.Inspect(context.Background(), handle); err == nil || !strings.Contains(err.Error(), "malformed inspect") {
		t.Fatalf("expected malformed inspect error, got %v", err)
	}
	caps, err := r.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !caps.SupportsHealth || !reflect.DeepEqual(caps.HealthChecks, []string{"process"}) || !caps.SupportsLogCapture {
		t.Fatalf("advertised OCI capabilities do not match implementation: %#v", caps)
	}
}

func TestOCIRuntimeMustReachEngineBeforeItCanBeAdvertised(t *testing.T) {
	r, _ := newFake(t)
	if err := r.VerifyAvailable(context.Background()); err != nil {
		t.Fatalf("available engine rejected: %v", err)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "unavailable")
	if err := r.VerifyAvailable(context.Background()); err == nil || !strings.Contains(err.Error(), "fake engine is unavailable") {
		t.Fatalf("unavailable engine was accepted: %v", err)
	}
}

func TestOCILogBuffersRetainOnlyBoundedRecentTail(t *testing.T) {
	var buffer tailBuffer
	if _, err := buffer.Write([]byte(strings.Repeat("x", maxOutputBytes))); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if len(buffer.data) != maxOutputBytes || !strings.HasSuffix(buffer.String(), "tail") {
		t.Fatalf("OCI log buffer did not preserve a bounded recent tail: len=%d suffix=%q", len(buffer.data), buffer.String()[len(buffer.data)-4:])
	}
}

func TestOCIRecoveryAdoptsOnlyRegistryAndLabelMatchesAfterRestart(t *testing.T) {
	r, engineState, recoveryPath := newRecoveryFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{AtomID: "atom-123", Generation: 4, Replica: 1, AssignmentID: "assignment-a", FencingEpoch: 9}
	handle, err := r.StartOwned(context.Background(), prepared, owner)
	if err != nil {
		t.Fatal(err)
	}
	registryInfo, err := os.Stat(recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.PathSeparator != '\\' && registryInfo.Mode().Perm() != 0600 {
		t.Fatalf("recovery registry mode is %o, want 0600", registryInfo.Mode().Perm())
	}
	record := readFake(t, engineState)
	labels := record.Containers[handle.ID].Labels
	if labels["io.k18labs.atomik.atom-id"] != owner.AtomID || labels["io.k18labs.atomik.generation"] != "4" || labels["io.k18labs.atomik.replica"] != "1" || labels["io.k18labs.atomik.assignment-id"] != owner.AssignmentID || labels["io.k18labs.atomik.fencing-epoch"] != "9" {
		t.Fatalf("owner identity labels are incomplete: %#v", labels)
	}

	// An unrelated engine container exists but has another runtime label. It
	// must remain invisible to recovery and unavailable through this handle set.
	record.Containers["other-container"] = fakeContainer{State: "running", Labels: map[string]string{"io.k18labs.atomik.runtime": "different-runtime"}}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engineState, encoded, 0600); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.identity != r.identity {
		t.Fatalf("runtime identity changed across restart: %q != %q", restarted.identity, r.identity)
	}
	recovered, err := restarted.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Handle.ID != handle.ID || recovered[0].Owner != owner || recovered[0].Status.State != ProcessRunning {
		t.Fatalf("unexpected recovered containers: %#v", recovered)
	}
	if err := restarted.Stop(context.Background(), Handle{ID: "other-container"}, time.Second); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("stop accepted unrelated engine container: %v", err)
	}
	if err := restarted.Stop(context.Background(), recovered[0].Handle, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Cleanup(context.Background(), recovered[0].Handle); err != nil {
		t.Fatal(err)
	}
}

func TestOCIRecoveryMarkerRejectsMissingInitializedRegistry(t *testing.T) {
	r, _, recoveryPath := newRecoveryFake(t)
	if _, err := os.Stat(recoveryMarkerPath(recoveryPath)); err != nil {
		t.Fatalf("constructor did not create initialization marker: %v", err)
	}
	if err := os.Remove(recoveryPath); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath); err == nil || !strings.Contains(err.Error(), "missing after initialization") {
		t.Fatalf("missing initialized registry was accepted: %v", err)
	}
	_ = r
}

func TestOCIRecoverySafelyMigratesValidRegistryWithoutMarker(t *testing.T) {
	r, engineState, recoveryPath := newRecoveryFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{AtomID: "atom-123", Generation: 2, Replica: 0}
	if _, err := r.StartOwned(context.Background(), prepared, owner); err != nil {
		t.Fatal(err)
	}
	marker := recoveryMarkerPath(recoveryPath)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath)
	if err != nil {
		t.Fatalf("valid legacy registry migration failed: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("legacy registry migration did not republish marker: %v", err)
	}
	recovered, err := restarted.Recover(context.Background())
	if err != nil || len(recovered) != 1 || recovered[0].Owner != owner {
		t.Fatalf("legacy registry was not recovered: %#v %v; engine=%s", recovered, err, engineState)
	}
}

func TestOCIRecoveryFailsClosedOnMatchingButUnregisteredContainer(t *testing.T) {
	r, engineState, recoveryPath := newRecoveryFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{AtomID: "atom-123", Generation: 1, Replica: 0}
	if _, err := r.StartOwned(context.Background(), prepared, owner); err != nil {
		t.Fatal(err)
	}
	// Create a second container with this runtime's label but no matching
	// durable record. Recovery must report ambiguity without adopting it.
	record := readFake(t, engineState)
	record.Containers["atomik-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] = fakeContainer{State: "running", Labels: map[string]string{
		"io.k18labs.atomik.runtime":    r.identity,
		"io.k18labs.atomik.atom-id":    owner.AtomID,
		"io.k18labs.atomik.generation": "1",
		"io.k18labs.atomik.replica":    "0",
	}}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engineState, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	if recovered, err := restarted.Recover(context.Background()); err == nil || recovered != nil {
		t.Fatalf("ambiguous container was adopted: recovered=%#v err=%v", recovered, err)
	}
}

func TestOCIRecoveryFailsClosedOnMalformedListingAndChangedLabels(t *testing.T) {
	r, engineState, recoveryPath := newRecoveryFake(t)
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{AtomID: "atom-123", Generation: 1, Replica: 0}
	if _, err := r.StartOwned(context.Background(), prepared, owner); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "malformed-list")
	if recovered, err := restarted.Recover(context.Background()); err == nil || recovered != nil {
		t.Fatalf("malformed labeled-container listing was adopted: recovered=%#v err=%v", recovered, err)
	}
	t.Setenv("ATOMIK_OCI_FAKE_MODE", "")

	record := readFake(t, engineState)
	for name, container := range record.Containers {
		if strings.HasPrefix(name, "atomik-") {
			container.Labels["io.k18labs.atomik.runtime"] = "another-runtime"
			record.Containers[name] = container
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engineState, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if recovered, err := restarted.Recover(context.Background()); err == nil || recovered != nil {
		t.Fatalf("container with changed owner labels was adopted: recovered=%#v err=%v", recovered, err)
	}
}

func TestOCIRecoveryRejectsCorruptRegistryAndOwnerIdentity(t *testing.T) {
	r, _, recoveryPath := newRecoveryFake(t)
	directory := filepath.Dir(recoveryPath)
	if os.PathSeparator != '\\' {
		if err := os.Chmod(directory, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath); err == nil {
			t.Fatal("reopening from a broad recovery directory was accepted")
		}
		if err := os.Chmod(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	prepared, err := r.Prepare(context.Background(), ociSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartOwned(context.Background(), prepared, OwnerIdentity{AtomID: "atom-123", Generation: 0, Replica: 0}); err == nil {
		t.Fatal("invalid owner identity was accepted")
	}
	if _, err := NewWithEngineAndRecoveryFile(fakeEngine, recoveryPath); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartOwned(context.Background(), prepared, OwnerIdentity{AtomID: "atom-123", Generation: 1, Replica: 0}); err != nil {
		t.Fatalf("start after restoring private recovery directory: %v", err)
	}
}
