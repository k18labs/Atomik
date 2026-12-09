package config

import (
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/domain"
)

const validManifest = `schema_version = 1
[atom]
name = "backend"
runtime = "native"
artifact = "./server"
replicas = 3
[resources]
cpu_millicores = 2000
memory_bytes = 536870912
[security]
isolation = "trusted"
verify_signature = false
privileged = false
[network]
provider = "vnet"
network = "production"
required = false
[deployment]
strategy = "recreate"
max_unavailable = 1
rollback_on_failure = true
`

func TestParseMapsDesignManifestAndReportsOptionalDegradation(t *testing.T) {
	result, err := Parse(strings.NewReader(validManifest))
	if err != nil {
		t.Fatal(err)
	}
	if result.Spec.Name != "backend" || result.Spec.Namespace != "default" || result.Spec.Runtime != domain.RuntimeNative {
		t.Fatalf("unexpected atom identity: %#v", result.Spec)
	}
	if result.Spec.Resources.CPUMilli != 2000 || result.Spec.Resources.MemoryBytes != 536870912 {
		t.Fatalf("unexpected resources: %#v", result.Spec.Resources)
	}
	if len(result.Degraded) == 0 || !strings.Contains(strings.Join(result.Degraded, " "), "network") {
		t.Fatalf("expected explicit network degradation, got %#v", result.Degraded)
	}
}

func TestParseRejectsLocalVolumesForNativeWithActionableError(t *testing.T) {
	manifest := validManifest + `
[[volumes]]
name = "data"
mount_path = "/var/lib/app"
`
	_, err := Parse(strings.NewReader(manifest))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "volume") || !strings.Contains(strings.ToLower(err.Error()), "oci") {
		t.Fatalf("native volume declaration should explain OCI-only support, got %v", err)
	}
}

func TestParseMapsSealSignatureSidecar(t *testing.T) {
	manifest := strings.Replace(validManifest, "verify_signature = false", "verify_signature = true\nsignature_path = \"/etc/atomik/signatures/backend.seal\"", 1)
	manifest = strings.Replace(manifest, "artifact = \"./server\"", "artifact = \"./server\"\ndigest = \"sha256:"+strings.Repeat("a", 64)+"\"", 1)
	caps := admission.NativeCapabilities()
	caps.ArtifactSignatureVerifier = true
	runtimeCaps := caps.Runtimes[domain.RuntimeNative]
	runtimeCaps.VerifySignatures = true
	caps.Runtimes[domain.RuntimeNative] = runtimeCaps
	result, err := parseWithCapabilities(strings.NewReader(manifest), caps)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Spec.Security.VerifySignature || result.Spec.Security.SignaturePath != "/etc/atomik/signatures/backend.seal" {
		t.Fatalf("signature configuration did not map from TOML: %#v", result.Spec.Security)
	}
}

func TestParseOCIManifestOnlyWhenCapabilitiesEnableOCI(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	manifest := strings.Replace(validManifest, "runtime = \"native\"", "runtime = \"oci\"", 1)
	manifest = strings.Replace(manifest, "artifact = \"./server\"", "artifact = \"registry.example/team/server@"+digest+"\"\ndigest = \""+digest+"\"", 1)
	manifest = strings.Replace(manifest, "isolation = \"trusted\"", "isolation = \"restricted\"", 1)
	manifest = strings.Replace(manifest, "[network]\nprovider = \"vnet\"\nnetwork = \"production\"\nrequired = false\n", "", 1)
	if _, err := Parse(strings.NewReader(manifest)); err == nil {
		t.Fatal("OCI manifest validated without explicitly enabled OCI capabilities")
	}
	caps := admission.WithRuntimeCapabilities(admission.NativeCapabilities(), domain.RuntimeOCI, admission.RuntimeCapabilities{
		Available: true,
		IsolationClasses: map[domain.IsolationClass]bool{
			domain.IsolationTrusted: true, domain.IsolationRestricted: true,
		},
		EnforcesCPU: true, EnforcesMemory: true, EnforcesPIDs: true,
		HealthChecks: map[string]bool{"process": true},
	})
	result, err := parseWithCapabilities(strings.NewReader(manifest), caps)
	if err != nil {
		t.Fatalf("OCI manifest with explicit runtime capabilities: %v", err)
	}
	if result.Spec.Runtime != domain.RuntimeOCI || result.Spec.Digest != digest {
		t.Fatalf("OCI manifest was not preserved: %#v", result.Spec)
	}
}

func TestParseOCIManifestVolumeRequiresConfiguredRootCapability(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	manifest := strings.Replace(validManifest, "runtime = \"native\"", "runtime = \"oci\"", 1)
	manifest = strings.Replace(manifest, "artifact = \"./server\"", "artifact = \"registry.example/team/server@"+digest+"\"\ndigest = \""+digest+"\"", 1)
	manifest = strings.Replace(manifest, "isolation = \"trusted\"", "isolation = \"restricted\"", 1)
	manifest = strings.Replace(manifest, "[network]\nprovider = \"vnet\"\nnetwork = \"production\"\nrequired = false\n", "", 1)
	manifest += "\n[[volumes]]\nname = \"data\"\nmount_path = \"/var/lib/app\"\n"
	caps := admission.WithRuntimeCapabilities(admission.NativeCapabilities(), domain.RuntimeOCI, admission.RuntimeCapabilities{
		Available:        true,
		IsolationClasses: map[domain.IsolationClass]bool{domain.IsolationTrusted: true, domain.IsolationRestricted: true},
		EnforcesCPU:      true, EnforcesMemory: true, EnforcesPIDs: true,
		HealthChecks: map[string]bool{"process": true},
	})
	if _, err := parseWithCapabilities(strings.NewReader(manifest), caps); err == nil || !strings.Contains(err.Error(), "operator-configured volume root") {
		t.Fatalf("OCI volume without a configured root capability should fail with guidance, got %v", err)
	}
	runtimeCaps := caps.Runtimes[domain.RuntimeOCI]
	runtimeCaps.SupportsLocalVolumes = true
	caps = admission.WithRuntimeCapabilities(caps, domain.RuntimeOCI, runtimeCaps)
	result, err := parseWithCapabilities(strings.NewReader(manifest), caps)
	if err != nil {
		t.Fatalf("OCI volume with a configured root capability: %v", err)
	}
	if len(result.Spec.Volumes) != 1 || result.Spec.Volumes[0] != (domain.VolumeClaim{Name: "data", MountPath: "/var/lib/app"}) {
		t.Fatalf("volume declaration was not preserved: %#v", result.Spec.Volumes)
	}
}

func TestParseManifestRetainsOnlySecretReferences(t *testing.T) {
	manifest := strings.Replace(validManifest, "artifact = \"./server\"", "artifact = \"./server\"\nsecret_refs = { API_TOKEN = \"secret://backend-api-v1\" }", 1)
	result, err := Parse(strings.NewReader(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if result.Spec.SecretRefs["API_TOKEN"] != "secret://backend-api-v1" {
		t.Fatalf("secret reference was not preserved: %#v", result.Spec.SecretRefs)
	}
	if _, exists := result.Spec.Environment["API_TOKEN"]; exists {
		t.Fatal("secret reference was converted into a literal environment value")
	}
}

func FuzzParseManifest(f *testing.F) {
	f.Add(validManifest)
	f.Add("[atom]\nname = [\n")
	f.Add("schema_version = 999\n[atom]\nname = \"x\"\n")
	f.Add("[atom]\nname = \"backend\"\nruntime = \"native\"\nartifact = \"./app\"\nreplicas = 1\n[resources]\ncpu_millicores=1\nmemory_bytes=1\n[security]\nisolation=\"trusted\"\nunknown_key=\"value\"\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 1<<20 {
			t.Skip()
		}
		result, err := Parse(strings.NewReader(input))
		if err != nil {
			return
		}
		if result.Spec.Name == "" || result.Spec.Namespace == "" || result.Spec.Replicas < 1 || result.Spec.SchemaVersion != domain.CurrentSchemaVersion {
			t.Fatalf("Parse accepted a manifest with invalid core fields: %#v", result.Spec)
		}
	})
}

func TestParseSeparatesPlacementRequestsFromEnforcedLimits(t *testing.T) {
	manifest := validManifest + `
[resources.limits]
cpu_millicores = 3000
memory_bytes = 1073741824
pids = 128
`
	caps := admission.NativeCapabilities()
	runtimeCaps := caps.Runtimes[domain.RuntimeNative]
	runtimeCaps.EnforcesCPU, runtimeCaps.EnforcesMemory, runtimeCaps.EnforcesPIDs = true, true, true
	caps.Runtimes[domain.RuntimeNative] = runtimeCaps
	result, err := parseWithCapabilities(strings.NewReader(manifest), caps)
	if err != nil {
		t.Fatal(err)
	}
	if result.Spec.Resources.CPUMilli != 2000 || result.Spec.Resources.MemoryBytes != 536870912 {
		t.Fatalf("placement requests changed: %#v", result.Spec.Resources)
	}
	limits := result.Spec.Resources.Limits
	if limits == nil || limits.CPUMilli != 3000 || limits.MemoryBytes != 1073741824 || limits.PIDs != 128 {
		t.Fatalf("hard resource limits were not parsed separately: %#v", limits)
	}
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "cannot enforce a hard CPU limit") {
		t.Fatalf("Parse() without configured native cgroups should reject limits, got %v", err)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	manifest := strings.Replace(validManifest, "replicas = 3", "replicas = 3\nreplicaz = 4", 1)
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "replicaz") {
		t.Fatalf("expected unknown field error mentioning replicaz, got %v", err)
	}
}

func TestParseRejectsUnavailableMandatorySecurity(t *testing.T) {
	manifest := strings.Replace(validManifest, "isolation = \"trusted\"", "isolation = \"restricted\"", 1)
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "cannot enforce isolation") {
		t.Fatalf("expected native isolation refusal, got %v", err)
	}
}

func TestParseRejectsMandatoryUnavailableNetworkProvider(t *testing.T) {
	manifest := strings.Replace(validManifest, "required = false", "required = true", 1)
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("expected required network provider refusal, got %v", err)
	}
}

func TestParseRejectsMissingRequiredFieldsAndInvalidResourceRanges(t *testing.T) {
	if _, err := Parse(strings.NewReader("schema_version = 1\n")); err == nil || !strings.Contains(err.Error(), "[atom] is required") {
		t.Fatalf("expected missing atom error, got %v", err)
	}
	manifest := strings.Replace(validManifest, "cpu_millicores = 2000", "cpu_millicores = 0", 1)
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "cpu_millicores") {
		t.Fatalf("expected invalid CPU request error, got %v", err)
	}
}

func TestParsePlacementConstraints(t *testing.T) {
	manifest := validManifest + `
[placement]
architectures = ["amd64", "arm64"]
node_selector = { region = "us-east", "k18.io/tier" = "edge" }
spread_failure_domains = true
`
	result, err := Parse(strings.NewReader(manifest))
	if err != nil {
		t.Fatal(err)
	}
	placement := result.Spec.Placement
	if len(placement.Architectures) != 2 || placement.Architectures[0] != "amd64" || placement.Architectures[1] != "arm64" {
		t.Fatalf("unexpected architecture placement constraint: %#v", placement.Architectures)
	}
	if placement.NodeSelector["region"] != "us-east" || placement.NodeSelector["k18.io/tier"] != "edge" || !placement.SpreadFailureDomains {
		t.Fatalf("unexpected placement constraints: %#v", placement)
	}
}

func TestParseRejectsUnsupportedArchitectureAndInvalidNodeSelector(t *testing.T) {
	unsupported := validManifest + "\n[placement]\narchitectures = [\"riscv64\"]\n"
	if _, err := Parse(strings.NewReader(unsupported)); err == nil || !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("expected unsupported placement architecture error, got %v", err)
	}
	invalidSelector := validManifest + "\n[placement]\nnode_selector = { \"bad key\" = \"value\" }\n"
	if _, err := Parse(strings.NewReader(invalidSelector)); err == nil || !strings.Contains(err.Error(), "invalid key") {
		t.Fatalf("expected invalid node selector key error, got %v", err)
	}
	invalidValue := validManifest + "\n[placement]\nnode_selector = { region = \"bad value\" }\n"
	if _, err := Parse(strings.NewReader(invalidValue)); err == nil || !strings.Contains(err.Error(), "invalid value") {
		t.Fatalf("expected invalid node selector value error, got %v", err)
	}
}

func TestParseAcceptsSupportedNativeHealthChecks(t *testing.T) {
	manifest := validManifest + "\n[health]\nkind = \"process\"\ninterval = \"10s\"\ntimeout = \"2s\"\n"
	result, err := Parse(strings.NewReader(manifest))
	if err != nil {
		t.Fatalf("supported process health check rejected: %v", err)
	}
	if result.Spec.Health.FailureThreshold != 3 {
		t.Fatalf("default health failure threshold = %d, want 3", result.Spec.Health.FailureThreshold)
	}
}

func TestParseMapsHealthChecksWhenRuntimeAdvertisesSupport(t *testing.T) {
	manifest := validManifest + `
[health]
kind = "http"
target = "http://127.0.0.1:8080/ready"
interval = "10s"
timeout = "2s"
`
	caps := admission.NativeCapabilities()
	runtimeCaps := caps.Runtimes[domain.RuntimeNative]
	runtimeCaps.HealthChecks = map[string]bool{"process": true, "http": true, "exec": true}
	caps.Runtimes[domain.RuntimeNative] = runtimeCaps
	result, err := parseWithCapabilities(strings.NewReader(manifest), caps)
	if err != nil {
		t.Fatal(err)
	}
	if result.Spec.Health.Kind != "http" || result.Spec.Health.Target != "http://127.0.0.1:8080/ready" || result.Spec.Health.Interval != 10*time.Second || result.Spec.Health.Timeout != 2*time.Second || result.Spec.Health.FailureThreshold != 3 {
		t.Fatalf("health config was not preserved: %#v", result.Spec.Health)
	}
}

func TestParseRejectsInvalidHTTPHealthTarget(t *testing.T) {
	manifest := validManifest + `
[health]
kind = "http"
target = "file:///etc/passwd"
interval = "10s"
timeout = "2s"
`
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "absolute http or https URL") {
		t.Fatalf("invalid HTTP health target error = %v", err)
	}
}

func TestParseMarksUnenforcedOptionalBondsReadinessBlocked(t *testing.T) {
	manifest := validManifest + "\n[[network.bonds]]\nsource = \"default/backend\"\ndestination = \"default/frontend\"\nprotocol = \"tcp\"\nports = [8080]\n"
	result, err := Parse(strings.NewReader(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if !result.ReadinessBlocked {
		t.Fatalf("expected readiness block for unenforced Bonds policy: %#v", result)
	}
}
func TestValidateAgentNetworkOptions(t *testing.T) {
	dir := t.TempDir()
	valid := AgentNetworkOptions{Enabled: true, UnderlayAddress: "192.0.2.5", ListenPort: 51820, OverlayCIDR: "10.18.0.0/24", StateDir: dir, WorkloadUID: 10001, WorkloadGID: 10001}
	cfg, err := valid.Validate()
	if err != nil || cfg.UnderlayAddress.String() != "192.0.2.5" || cfg.ListenPort != 51820 || cfg.OverlayCIDR.String() != "10.18.0.0/24" || cfg.StateDir != dir {
		t.Fatalf("valid options produced config=%+v err=%v", cfg, err)
	}
	ipv6 := valid
	ipv6.OverlayCIDR = "fd18::/64"
	if cfg, err := ipv6.Validate(); err != nil || cfg.OverlayCIDR.String() != "fd18::/64" {
		t.Fatalf("ULA overlay options produced config=%+v err=%v", cfg, err)
	}
	if _, err := (AgentNetworkOptions{}).Validate(); err != nil {
		t.Fatalf("disabled networking: %v", err)
	}
	for _, tc := range []struct {
		name, field string
		change      func(*AgentNetworkOptions)
	}{
		{"missing address", "underlay", func(o *AgentNetworkOptions) { o.UnderlayAddress = "" }},
		{"hostname", "underlay", func(o *AgentNetworkOptions) { o.UnderlayAddress = "atomik.local" }},
		{"address with port", "underlay", func(o *AgentNetworkOptions) { o.UnderlayAddress = "192.0.2.5:51820" }},
		{"loopback", "underlay", func(o *AgentNetworkOptions) { o.UnderlayAddress = "127.0.0.1" }},
		{"link local", "underlay", func(o *AgentNetworkOptions) { o.UnderlayAddress = "fe80::1%eth0" }},
		{"zero port", "listen-port", func(o *AgentNetworkOptions) { o.ListenPort = 0 }},
		{"oversized port", "listen-port", func(o *AgentNetworkOptions) { o.ListenPort = 65536 }},
		{"missing prefix", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "" }},
		{"malformed prefix", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "10.18.0.0/33" }},
		{"host bits set", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "10.18.0.7/24" }},
		{"public IPv4", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "192.0.2.0/24" }},
		{"broad IPv4", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "128.0.0.0/1" }},
		{"straddles private IPv4", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "172.0.0.0/8" }},
		{"public IPv6", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "2001:db8::/64" }},
		{"straddles ULA IPv6", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "fc00::/6" }},
		{"no workload addresses", "overlay", func(o *AgentNetworkOptions) { o.OverlayCIDR = "10.18.0.0/31" }},
		{"missing state dir", "state-dir", func(o *AgentNetworkOptions) { o.StateDir = "" }},
		{"relative state dir", "state-dir", func(o *AgentNetworkOptions) { o.StateDir = "relative" }},
		{"settings while disabled", "enable-bonds", func(o *AgentNetworkOptions) { o.Enabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := valid
			tc.change(&opts)
			if _, err := opts.Validate(); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("error = %v, want %s validation error", err, tc.field)
			}
		})
	}
}

func TestParseBondUsesQualifiedServiceIdentities(t *testing.T) {
	input := strings.Replace(validManifest, "name = \"backend\"", "name = \"backend\"\nnamespace = \"apps\"", 1)
	input += "\n[[network.bonds]]\nsource = \"apps/backend\"\ndestination = \"storage/database\"\nprotocol = \"UDP\"\nports = [53]\n"
	result, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	bonds := result.Spec.Network.Bonds
	if len(bonds) != 1 || bonds[0].Source != "apps/backend" || bonds[0].Destination != "storage/database" || bonds[0].Protocol != "udp" || !result.ReadinessBlocked {
		t.Fatalf("unexpected Bond result: %#v", result)
	}
}

func TestParseRejectsAgentNetworkSettingsInWorkloadManifest(t *testing.T) {
	input := strings.Replace(validManifest, "[network]", "[network]\nunderlay_address = \"192.0.2.5\"", 1)
	if _, err := Parse(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "unknown manifest field") {
		t.Fatalf("Parse() error = %v, want unknown operator field", err)
	}
}
