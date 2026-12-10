package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/k18labs/atomik/internal/auth"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/paths"
	"github.com/k18labs/atomik/internal/secrets"
	"github.com/k18labs/atomik/internal/state"
)

const cliManifest = `schema_version = 1
[atom]
name = "backend"
runtime = "native"
artifact = "/usr/local/bin/backend"
replicas = 1
environment = { API_SECRET = "should-not-display" }
[resources]
cpu_millicores = 100
memory_bytes = 1048576
[security]
isolation = "trusted"
verify_signature = false
privileged = false
`

func TestManifestCapabilitiesIncludeEmbeddedWASMButNotDisabledOCI(t *testing.T) {
	caps := manifestCapabilities(false)
	if !caps.Runtimes[domain.RuntimeWASM].Available || caps.Runtimes[domain.RuntimeOCI].Available {
		t.Fatalf("manifest runtime availability mismatch: wasm=%#v oci=%#v", caps.Runtimes[domain.RuntimeWASM], caps.Runtimes[domain.RuntimeOCI])
	}
}

func TestServerManifestCapabilitiesEnableOnlyReportedSignatureVerifiersAndVolumes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"features":{"signature_verification":true},"runtimes":{"native":{"verify_signatures":true},"wasm":{"verify_signatures":true},"oci":{"verify_signatures":false,"local_volumes":true}}}`))
	}))
	defer server.Close()
	client := &cli{endpoint: server.URL, token: "test-token", http: server.Client(), out: io.Discard, errOut: io.Discard}
	caps, err := client.serverManifestCapabilities(true)
	if err != nil {
		t.Fatal(err)
	}
	if !caps.ArtifactSignatureVerifier || !caps.Runtimes[domain.RuntimeNative].VerifySignatures || !caps.Runtimes[domain.RuntimeWASM].VerifySignatures || !caps.Runtimes[domain.RuntimeOCI].Available || !caps.Runtimes[domain.RuntimeOCI].SupportsLocalVolumes {
		t.Fatalf("server signature capabilities were not applied faithfully: %#v", caps)
	}
}

func TestArtifactImportStoresImmutableDigestAddressedCopy(t *testing.T) {
	source := filepath.Join(t.TempDir(), "program")
	contents := []byte("trusted local executable fixture")
	if err := os.WriteFile(source, contents, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(t.TempDir(), "state")
	var out, errOut bytes.Buffer
	if code := run([]string{"artifact", "import", "--data-dir", dataDir, source}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	sum := sha256.Sum256(contents)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	wantPath := filepath.Join(dataDir, "artifacts", strings.TrimPrefix(digest, "sha256:"))
	if !strings.Contains(out.String(), "Digest: "+digest) || !strings.Contains(out.String(), "Path: "+wantPath) {
		t.Fatalf("unexpected import output: %s", out.String())
	}
	got, err := os.ReadFile(wantPath)
	if err != nil || !bytes.Equal(got, contents) {
		t.Fatalf("stored artifact=%q err=%v", got, err)
	}
}

func TestArtifactImportDoesNotChangeExistingDataDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permissions are controlled by ACLs")
	}
	dataDir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(source, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"artifact", "import", "--data-dir", dataDir, source}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	info, err := os.Stat(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("artifact import changed existing data directory to %04o", info.Mode().Perm())
	}
}

func writeManifest(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.toml")
	if err := os.WriteFile(path, []byte(cliManifest), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidateDoesNotPrintEnvironmentValues(t *testing.T) {
	manifest := writeManifest(t)
	var out, errOut bytes.Buffer
	if code := run([]string{"validate", manifest}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Manifest valid") || strings.Contains(out.String(), "should-not-display") {
		t.Fatalf("unexpected validation output: %s", out.String())
	}
}

func TestSecretSetStoresValueWithoutPrintingIt(t *testing.T) {
	const secretValue = "private-api-token-77"
	source := filepath.Join(t.TempDir(), "secret-input")
	if err := os.WriteFile(source, []byte(secretValue), 0600); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	var out, errOut bytes.Buffer
	if code := run([]string{"secret", "set", "--data-dir", dataDir, "--from-file", source, "backend-api-v1"}, &out, &errOut); code != 0 {
		t.Fatalf("secret set code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "secret://backend-api-v1") || strings.Contains(out.String(), secretValue) {
		t.Fatalf("secret command output contained the value or omitted its reference: %q", out.String())
	}
	store, err := secrets.Open(filepath.Join(dataDir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := store.Resolve(context.Background(), "secret://backend-api-v1")
	if err != nil || resolved != secretValue {
		t.Fatalf("stored secret resolve = %q, %v", resolved, err)
	}
}

func TestValidateOCIRequiresExplicitRuntimeFlag(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	manifest := strings.Replace(cliManifest, `runtime = "native"`, `runtime = "oci"`, 1)
	manifest = strings.Replace(manifest, `artifact = "/usr/local/bin/backend"`, `artifact = "registry.example/team/backend@`+digest+`"`+"\ndigest = \""+digest+"\"", 1)
	manifest = strings.Replace(manifest, `isolation = "trusted"`, `isolation = "restricted"`, 1)
	path := filepath.Join(t.TempDir(), "oci.toml")
	if err := os.WriteFile(path, []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"validate", path}, &out, &errOut); code == 0 {
		t.Fatal("OCI manifest validated without explicit runtime selection")
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"validate", "--oci", path}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Runtime: oci") {
		t.Fatalf("OCI validation with explicit selection: code=%d stderr=%s output=%s", code, errOut.String(), out.String())
	}
}

func TestPlanStatesNativeEnforcementLimitsHonestly(t *testing.T) {
	manifest := writeManifest(t)
	var out, errOut bytes.Buffer
	if code := run([]string{"plan", manifest}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	for _, phrase := range []string{"[resources] values are scheduling requests, not hard limits.", "does not enforce a hard CPU limit", "No workload has been started"} {
		if !strings.Contains(out.String(), phrase) {
			t.Fatalf("plan missing %q: %s", phrase, out.String())
		}
	}
}

func TestPlanReportsWASIGuestLimitsAndHostRestrictions(t *testing.T) {
	manifest := filepath.Join(t.TempDir(), "wasm.toml")
	contents := `schema_version = 1
[atom]
name = "guest"
runtime = "wasm"
artifact = "/tmp/guest.wasm"
digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
replicas = 1
[resources]
cpu_millicores = 100
memory_bytes = 8388608
[resources.limits]
memory_bytes = 16777216
[security]
isolation = "trusted"
`
	if err := os.WriteFile(manifest, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"plan", manifest}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	for _, phrase := range []string{
		"Plan: in-process WASI Preview 1 module, host filesystem and network disabled",
		"enforces guest linear memory up to 16777216 bytes",
		"hard CPU/PID ceilings are unsupported",
		"No workload has been started",
	} {
		if !strings.Contains(out.String(), phrase) {
			t.Fatalf("WASM plan missing %q: %s", phrase, out.String())
		}
	}
}

func TestPlanReportsReadinessBlockForUnenforcedBonds(t *testing.T) {
	manifest := filepath.Join(t.TempDir(), "bonds.toml")
	contents := cliManifest + "\n[network]\n[[network.bonds]]\nsource = \"default/backend\"\ndestination = \"default/frontend\"\nprotocol = \"tcp\"\nports = [8080]\n"
	if err := os.WriteFile(manifest, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"plan", manifest}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Readiness blocked: requested Bonds policy is not enforced.") {
		t.Fatalf("plan did not report readiness block: %s", out.String())
	}
}

func TestDeployUsesBearerAndDoesNotPrintManifestSecrets(t *testing.T) {
	const token = "atk_cli-test-token"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/capabilities" {
			if got := r.Header.Get("Authorization"); got != "Bearer "+token {
				t.Errorf("capability authorization = %q", got)
			}
			_, _ = fmt.Fprint(w, `{"features":{"signature_verification":false},"runtimes":{"native":{"verify_signatures":false},"wasm":{"verify_signatures":false},"oci":{"verify_signatures":false}}}`)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/deployments" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("authorization = %q", got)
		}
		var request struct {
			Spec struct {
				Name        string            `json:"name"`
				Environment map[string]string `json:"environment"`
			} `json:"spec"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		if request.Spec.Name != "backend" || request.Spec.Environment["API_SECRET"] != "should-not-display" {
			t.Errorf("unexpected deployment request: %#v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"metadata":{"id":"atom-1","namespace":"default","name":"backend"},"spec":{"name":"backend","environment":{"API_SECRET":"[REDACTED]"}},"status":{"phase":"Pending"}}`)
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"deploy", writeManifest(t)}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if strings.Contains(out.String(), "should-not-display") || strings.Contains(out.String(), token) {
		t.Fatalf("secret leaked to output: %s", out.String())
	}
}

func TestInitCreatesTokenOnceAndRefusesSecondDefaultAdmin(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "private-state")
	var firstOut, firstErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &firstOut, &firstErr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, firstErr.String())
	}
	const tokenPrefix = "ATOMIK_TOKEN="
	lines := strings.Split(firstOut.String(), "\n")
	var token string
	for _, line := range lines {
		if strings.HasPrefix(line, tokenPrefix) {
			token = strings.TrimPrefix(line, tokenPrefix)
		}
	}
	if !strings.HasPrefix(token, "atk_") {
		t.Fatalf("init did not print a bearer token exactly as documented: %s", firstOut.String())
	}
	contents, err := os.ReadFile(filepath.Join(dataDir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), token) {
		t.Fatal("plaintext token was persisted")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "atomik.db")); err != nil {
		t.Fatalf("database not initialized: %v", err)
	}
	var secondOut, secondErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &secondOut, &secondErr); code == 0 || !strings.Contains(secondErr.String(), "ATOMIK_TOKEN") {
		t.Fatalf("second init should refuse another default admin: code=%d stderr=%s", code, secondErr.String())
	}
}

func TestAuthRotateAdminRevokesPriorCredentialsOffline(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "state")
	var initOut, initErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &initOut, &initErr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, initErr.String())
	}
	var oldToken string
	for _, line := range strings.Split(initOut.String(), "\n") {
		if strings.HasPrefix(line, "ATOMIK_TOKEN=") {
			oldToken = strings.TrimPrefix(line, "ATOMIK_TOKEN=")
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"auth", "rotate-admin", "--data-dir", dataDir}, &out, &errOut); code != 0 {
		t.Fatalf("rotate code=%d stderr=%s", code, errOut.String())
	}
	var newToken string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "ATOMIK_TOKEN=") {
			newToken = strings.TrimPrefix(line, "ATOMIK_TOKEN=")
		}
	}
	if oldToken == "" || newToken == "" || newToken == oldToken {
		t.Fatalf("rotation output did not contain distinct one-time tokens: %q", out.String())
	}
	manager, err := auth.Open(filepath.Join(dataDir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(oldToken); err == nil {
		t.Fatal("old token remained valid after offline recovery")
	}
	identity, err := manager.Authenticate(newToken)
	if err != nil || identity.Role != auth.RoleAdmin {
		t.Fatalf("new token identity=%#v err=%v, want admin", identity, err)
	}
}

func TestAuthRotateAdminRequiresDaemonDataDirectoryLock(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "state")
	var initOut, initErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &initOut, &initErr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, initErr.String())
	}
	lock, err := paths.AcquireDataDirLock(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	var out, errOut bytes.Buffer
	if code := run([]string{"auth", "rotate-admin", "--data-dir", dataDir}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "already in use") {
		t.Fatalf("rotation while locked code=%d stderr=%q, want lock error", code, errOut.String())
	}
}

func TestBackupCommandsCreateAndRestoreCompleteDataDirectory(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "source")
	var initOut, initErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &initOut, &initErr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, initErr.String())
	}
	var token string
	for _, line := range strings.Split(initOut.String(), "\n") {
		if strings.HasPrefix(line, "ATOMIK_TOKEN=") {
			token = strings.TrimPrefix(line, "ATOMIK_TOKEN=")
		}
	}
	bundle := filepath.Join(t.TempDir(), "atomik-backup.zip")
	var createOut, createErr bytes.Buffer
	if code := run([]string{"backup", "create", "--data-dir", dataDir, "--output", bundle}, &createOut, &createErr); code != 0 {
		t.Fatalf("backup create code=%d stderr=%s", code, createErr.String())
	}
	restored := filepath.Join(t.TempDir(), "restored")
	var restoreOut, restoreErr bytes.Buffer
	if code := run([]string{"backup", "restore", "--input", bundle, "--data-dir", restored}, &restoreOut, &restoreErr); code != 0 {
		t.Fatalf("backup restore code=%d stderr=%s", code, restoreErr.String())
	}
	manager, err := auth.Open(filepath.Join(restored, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(token); err != nil {
		t.Fatalf("restored credentials reject token: %v", err)
	}
	info, err := state.ValidateBackup(t.Context(), filepath.Join(restored, "atomik.db"))
	if err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != domain.CurrentSchemaVersion {
		t.Fatalf("restored schema version=%d, want %d", info.SchemaVersion, domain.CurrentSchemaVersion)
	}
}

func TestBackupCreateRequiresDaemonDataDirectoryLock(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "source")
	var initOut, initErr bytes.Buffer
	if code := run([]string{"init", "--data-dir", dataDir}, &initOut, &initErr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, initErr.String())
	}
	lock, err := paths.AcquireDataDirLock(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	var out, errOut bytes.Buffer
	if code := run([]string{"backup", "create", "--data-dir", dataDir, "--output", filepath.Join(t.TempDir(), "backup.zip")}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "already in use") {
		t.Fatalf("backup while locked code=%d stderr=%q, want lock error", code, errOut.String())
	}
}

func TestManagementCommandRequiresToken(t *testing.T) {
	t.Setenv("ATOMIK_TOKEN", "")
	var out, errOut bytes.Buffer
	if code := run([]string{"atoms", "list"}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "ATOMIK_TOKEN is unset") {
		t.Fatalf("expected missing token error, code=%d stderr=%s", code, errOut.String())
	}
}

func TestCLIAndDaemonShareDefaultDataDirectory(t *testing.T) {
	stateHome := filepath.Join(t.TempDir(), "xdg-state")
	t.Setenv("XDG_STATE_HOME", stateHome)
	cliPath, err := defaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	daemonPath, err := paths.DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(stateHome, "atomik")
	if cliPath != want || daemonPath != want || cliPath != daemonPath {
		t.Fatalf("CLI path=%q daemon path=%q, want shared %q", cliPath, daemonPath, want)
	}
}

func TestRequireTokenRejectsRemoteHTTPAndAllowsLoopbackOrHTTPS(t *testing.T) {
	for _, endpoint := range []string{"http://203.0.113.10:7681", "http://management.example:7681"} {
		c := &cli{endpoint: endpoint, token: "atk_test"}
		if err := c.requireToken(); err == nil || !strings.Contains(err.Error(), "over remote HTTP") {
			t.Errorf("requireToken(%q) error = %v, want remote HTTP rejection", endpoint, err)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:7681", "http://[::1]:7681", "https://management.example:7681"} {
		c := &cli{endpoint: endpoint, token: "atk_test"}
		if err := c.requireToken(); err != nil {
			t.Errorf("requireToken(%q) = %v", endpoint, err)
		}
	}
}

func TestRedirectCannotForwardBearerToRemoteHTTP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://203.0.113.10:7681/v1/atoms", nil)
	req.Header.Set("Authorization", "Bearer atk_test")
	if err := checkRedirect(req, []*http.Request{{}}); err == nil || !strings.Contains(err.Error(), "over remote HTTP") {
		t.Fatalf("remote HTTP redirect error = %v", err)
	}
	loopbackURL, _ := url.Parse("http://127.0.0.1:7681/v1/atoms")
	loopback := &http.Request{URL: loopbackURL, Header: http.Header{"Authorization": []string{"Bearer atk_test"}}}
	if err := checkRedirect(loopback, []*http.Request{{}}); err != nil {
		t.Fatalf("loopback redirect rejected: %v", err)
	}
}

func TestAtomsListPrintsPageMetadataAndNextOffset(t *testing.T) {
	const token = "atk_pagination-test"
	next := 4
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("authorization = %q", got)
		}
		if r.URL.Query().Get("limit") != "2" || r.URL.Query().Get("offset") != "2" {
			t.Errorf("query = %q", r.URL.RawQuery)
		}
		writeAtomPage(w, 2, 5, 2, 2, []domain.Atom{cliTestAtom("atom-3", "three"), cliTestAtom("atom-4", "four")}, &next)
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"atoms", "list", "--limit", "2", "--offset", "2"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"atom-3", "Page: offset 2, 2 returned of 5 total (limit 2)", "Next offset: 4", "atomik atoms list --limit 2 --offset 4"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
}

func TestInspectWalksPagesUntilNamedAtomIsFound(t *testing.T) {
	const token = "atk_inspect-pagination"
	var offsets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("authorization = %q", got)
		}
		switch r.URL.Path {
		case "/v1/atoms":
			offset := r.URL.Query().Get("offset")
			offsets = append(offsets, offset)
			switch offset {
			case "0":
				next := 2
				writeAtomPage(w, 2, 3, 0, 100, []domain.Atom{cliTestAtom("atom-1", "one"), cliTestAtom("atom-2", "two")}, &next)
			case "2":
				writeAtomPage(w, 1, 3, 2, 100, []domain.Atom{cliTestAtom("atom-3", "three")}, nil)
			default:
				t.Errorf("unexpected offset %q", offset)
			}
		case "/v1/deployments/atom-3":
			_ = json.NewEncoder(w).Encode(cliTestAtom("atom-3", "three"))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"inspect", "default/three"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if len(offsets) != 2 || offsets[0] != "0" || offsets[1] != "2" {
		t.Fatalf("inspection read offsets %#v", offsets)
	}
	if !strings.Contains(out.String(), "atom-3") {
		t.Fatalf("inspection response missing atom: %s", out.String())
	}
}

func TestStopUsesObservedGenerationAndResourceVersion(t *testing.T) {
	const token = "atk_stop-version-check"
	atom := cliTestAtom("atom-stop", "backend")
	atom.Metadata.Generation, atom.Metadata.ResourceVersion = 4, 9
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/deployments/atom-stop" {
			_ = json.NewEncoder(w).Encode(atom)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/deployments/atom-stop/stop" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
			return
		}
		var body map[string]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body["expected_generation"] != 4 || body["expected_resource_version"] != 9 {
			t.Errorf("stop request versions = %#v", body)
		}
		atom.Spec.Suspended = true
		atom.Metadata.Generation++
		atom.Metadata.ResourceVersion++
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(atom)
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"stop", "atom-stop"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Stop requested") || !strings.Contains(out.String(), `"suspended": true`) {
		t.Fatalf("stop output missing acknowledgement or suspended spec: %s", out.String())
	}
}

func TestScaleUsesObservedGenerationResourceVersionAndReplicaTarget(t *testing.T) {
	const token = "atk_scale-version-check"
	atom := cliTestAtom("atom-scale", "backend")
	atom.Metadata.Generation, atom.Metadata.ResourceVersion = 7, 11
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/deployments/atom-scale" {
			_ = json.NewEncoder(w).Encode(atom)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/deployments/atom-scale/scale" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
			return
		}
		var body map[string]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body["expected_generation"] != 7 || body["expected_resource_version"] != 11 || body["replicas"] != 3 {
			t.Errorf("scale request = %#v", body)
		}
		atom.Spec.Replicas = 3
		atom.Metadata.Generation++
		atom.Metadata.ResourceVersion++
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(atom)
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"scale", "atom-scale", "--replicas", "3"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Scale requested") || !strings.Contains(out.String(), `"replicas": 3`) {
		t.Fatalf("scale output missing acknowledgement or new replica count: %s", out.String())
	}
}

func TestRollbackUsesCASAndRequestedRevision(t *testing.T) {
	const token = "atk_rollback-version-check"
	atom := cliTestAtom("atom-rollback", "backend")
	atom.Metadata.Generation, atom.Metadata.ResourceVersion = 8, 12
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/deployments/atom-rollback" {
			_ = json.NewEncoder(w).Encode(atom)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/deployments/atom-rollback/rollback" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
			return
		}
		var body map[string]int64
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body["revision"] != 2 || body["expected_generation"] != 8 || body["expected_resource_version"] != 12 {
			t.Errorf("rollback request = %#v", body)
		}
		atom.Spec.Replicas = 1
		atom.Metadata.Generation++
		atom.Metadata.ResourceVersion++
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(atom)
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"rollback", "atom-rollback", "--revision", "2"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"Rollback restores desired configuration only", "external side effects", `"replicas": 1`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("rollback output missing %q: %s", want, out.String())
		}
	}
}

func TestStatusAggregatesEveryAtomPage(t *testing.T) {
	const token = "atk_status-pagination"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("offset") {
		case "0":
			next := 2
			first := cliTestAtom("atom-1", "one")
			first.Status.ReadyReplicas = 1
			failed := cliTestAtom("atom-2", "two")
			failed.Status.Phase = domain.PhaseFailed
			writeAtomPage(w, 2, 3, 0, 100, []domain.Atom{first, failed}, &next)
		case "2":
			last := cliTestAtom("atom-3", "three")
			last.Status.ReadyReplicas = 2
			writeAtomPage(w, 1, 3, 2, 100, []domain.Atom{last}, nil)
		default:
			t.Errorf("unexpected offset %q", r.URL.Query().Get("offset"))
		}
	}))
	defer server.Close()
	t.Setenv("ATOMIK_ENDPOINT", server.URL)
	t.Setenv("ATOMIK_TOKEN", token)
	var out, errOut bytes.Buffer
	if code := run([]string{"status"}, &out, &errOut); code != 0 {
		t.Fatalf("run code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"Atoms: 3", "Ready replicas: 3", "Failed atoms: 1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output missing %q: %s", want, out.String())
		}
	}
}

func cliTestAtom(id, name string) domain.Atom {
	return domain.Atom{
		Metadata: domain.ObjectMeta{ID: id, Namespace: "default", Name: name},
		Spec:     domain.AtomSpec{Name: name, Namespace: "default", Runtime: domain.RuntimeNative, Replicas: 1},
		Status:   domain.AtomStatus{Phase: domain.PhaseRunning, DesiredReplicas: 1},
	}
}

func writeAtomPage(w http.ResponseWriter, count int, total int64, offset, limit int, items []domain.Atom, next *int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Items      []domain.Atom `json:"items"`
		Count      int           `json:"count"`
		Total      int64         `json:"total"`
		Limit      int           `json:"limit"`
		Offset     int           `json:"offset"`
		NextOffset *int          `json:"next_offset"`
	}{Items: items, Count: count, Total: total, Limit: limit, Offset: offset, NextOffset: next})
}
