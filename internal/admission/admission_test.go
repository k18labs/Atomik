package admission

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/k18labs/atomik/internal/domain"
)

func nativeSpec() domain.AtomSpec {
	return domain.AtomSpec{
		SchemaVersion: domain.CurrentSchemaVersion,
		Name:          "backend",
		Runtime:       domain.RuntimeNative,
		Artifact:      "/usr/local/bin/backend",
		Replicas:      2,
		Resources:     domain.ResourceRequest{CPUMilli: 2000, MemoryBytes: 512 << 20, PIDs: 100},
		Security:      domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
}

func TestValidateNativeSpecAndReportsUnenforcedRequests(t *testing.T) {
	result, err := Validate(nativeSpec(), NativeCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	if result.Spec.Namespace != "default" {
		t.Fatalf("default namespace = %q", result.Spec.Namespace)
	}
	if result.ReadinessBlocked {
		t.Fatal("ordinary native spec should not be blocked from readiness")
	}
	if result.Spec.Restart.Mode != "on-failure" || result.Spec.Restart.MaxRetries != 3 || result.Spec.Deployment.Strategy != "recreate" {
		t.Fatalf("lifecycle defaults not applied: restart=%#v deployment=%#v", result.Spec.Restart, result.Spec.Deployment)
	}
	if len(result.Conditions) != 3 || result.Conditions[0].Reason != "CPURequestNotEnforced" || result.Conditions[1].Reason != "MemoryRequestNotEnforced" || result.Conditions[2].Reason != "PIDRequestNotEnforced" {
		t.Fatalf("native resource requests must remain clearly degraded: %#v", result.Conditions)
	}
}

func TestValidateProtectedSecretReferences(t *testing.T) {
	spec := nativeSpec()
	spec.SecretRefs = map[string]string{"API_TOKEN": "secret://backend-api-v1"}
	result, err := Validate(spec, NativeCapabilities())
	if err != nil || result.Spec.SecretRefs["API_TOKEN"] != "secret://backend-api-v1" {
		t.Fatalf("valid secret reference rejected or changed: result=%#v err=%v", result, err)
	}
	caps := NativeCapabilities()
	caps.SecretReferences = false
	if _, err := Validate(spec, caps); !IsCode(err, CodeUnsupportedCapability) {
		t.Fatalf("secret reference accepted without provider: %v", err)
	}
	for _, invalid := range []domain.AtomSpec{
		func() domain.AtomSpec {
			next := spec
			next.SecretRefs = map[string]string{"BAD KEY": "secret://ok"}
			return next
		}(),
		func() domain.AtomSpec {
			next := spec
			next.SecretRefs = map[string]string{"API_TOKEN": "file:///tmp/secret"}
			return next
		}(),
		func() domain.AtomSpec {
			next := spec
			next.Environment = map[string]string{"API_TOKEN": "literal"}
			return next
		}(),
	} {
		if _, err := Validate(invalid, NativeCapabilities()); err == nil {
			t.Fatalf("invalid secret reference configuration was accepted: %#v", invalid.SecretRefs)
		}
	}
}

func TestValidateRejectsUnimplementedRollingStrategy(t *testing.T) {
	spec := nativeSpec()
	spec.Deployment.Strategy = "rolling"
	_, err := Validate(spec, NativeCapabilities())
	var admissionErr *Error
	if !errors.As(err, &admissionErr) || admissionErr.Code != CodeUnsupportedCapability || admissionErr.Field != "deployment.strategy" {
		t.Fatalf("rolling strategy error = %#v", err)
	}
}

func TestValidateRejectsUnimplementedAutomaticRollback(t *testing.T) {
	spec := nativeSpec()
	spec.Deployment.RollbackOnFailure = true
	_, err := Validate(spec, NativeCapabilities())
	var admissionErr *Error
	if !errors.As(err, &admissionErr) || admissionErr.Code != CodeUnsupportedCapability || admissionErr.Field != "deployment.rollback_on_failure" {
		t.Fatalf("automatic rollback error = %#v", err)
	}
}

func TestValidateRejectsUnsupportedRuntimeAndIsolation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
		code   Code
		field  string
	}{
		{"runtime", func(s *domain.AtomSpec) { s.Runtime = domain.RuntimeOCI }, CodeUnsupportedRuntime, "runtime"},
		{"isolation", func(s *domain.AtomSpec) { s.Security.Isolation = domain.IsolationRestricted }, CodeUnsupportedCapability, "security.isolation"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := nativeSpec()
			tc.mutate(&spec)
			_, err := Validate(spec, NativeCapabilities())
			var admissionErr *Error
			if !errors.As(err, &admissionErr) || admissionErr.Code != tc.code || admissionErr.Field != tc.field {
				t.Fatalf("Validate() error = %#v, want %s on %s", err, tc.code, tc.field)
			}
		})
	}
}

func TestValidateRejectsRequiredUnavailableProvidersAndSignatureVerification(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
		field  string
	}{
		{"memory provider", func(s *domain.AtomSpec) { s.Security.MemoryProvider = "memguard"; s.Security.MemoryRequired = true }, "security.memory.provider"},
		{"network provider", func(s *domain.AtomSpec) { s.Network.Provider = "vnet"; s.Network.Required = true }, "network.provider"},
		{"network security provider", func(s *domain.AtomSpec) { s.Security.NetworkProvider = "vnet"; s.Security.NetworkRequired = true }, "network.provider"},
		{"signature verifier", func(s *domain.AtomSpec) {
			s.Security.VerifySignature = true
			s.Digest = "sha256:" + strings.Repeat("a", 64)
		}, "security.verify_signature"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := nativeSpec()
			tc.mutate(&spec)
			_, err := Validate(spec, NativeCapabilities())
			var admissionErr *Error
			if !errors.As(err, &admissionErr) || admissionErr.Code != CodeUnsupportedCapability || admissionErr.Field != tc.field {
				t.Fatalf("Validate() error = %#v, want unsupported capability on %s", err, tc.field)
			}
		})
	}
}

func TestResourceLimitsRequireTruthfulRuntimeCapability(t *testing.T) {
	spec := nativeSpec()
	spec.Resources.Limits = &domain.ResourceLimits{CPUMilli: 2500, MemoryBytes: 1 << 30, PIDs: 128}
	if _, err := Validate(spec, NativeCapabilities()); !IsCode(err, CodeUnsupportedCapability) {
		t.Fatalf("limits without a cgroup capability error = %v", err)
	}
	caps := NativeCapabilities()
	runtimeCaps := caps.Runtimes[domain.RuntimeNative]
	runtimeCaps.EnforcesCPU, runtimeCaps.EnforcesMemory, runtimeCaps.EnforcesPIDs = true, true, true
	caps.Runtimes[domain.RuntimeNative] = runtimeCaps
	if _, err := Validate(spec, caps); err != nil {
		t.Fatalf("limits with an advertised cgroup capability: %v", err)
	}
	spec.Resources.Limits.CPUMilli = 1000
	if _, err := Validate(spec, caps); !IsCode(err, CodeInvalidSpec) || !strings.Contains(err.Error(), "at least the CPU scheduling request") {
		t.Fatalf("limit below placement request error = %v", err)
	}
}

func TestValidateRejectsEmptyHardLimitsBlock(t *testing.T) {
	spec := nativeSpec()
	spec.Resources.Limits = &domain.ResourceLimits{}
	_, err := Validate(spec, NativeCapabilities())
	if !IsCode(err, CodeInvalidSpec) || !strings.Contains(err.Error(), "at least one hard resource limit") {
		t.Fatalf("empty limits error = %v", err)
	}
}

func TestValidateHealthChecksAndBounds(t *testing.T) {
	caps := NativeCapabilities()
	runtimeCaps := caps.Runtimes[domain.RuntimeNative]
	runtimeCaps.HealthChecks = map[string]bool{"process": true, "http": true, "exec": true}
	caps.Runtimes[domain.RuntimeNative] = runtimeCaps

	tests := []struct {
		name  string
		check domain.HealthCheck
		valid bool
		field string
	}{
		{"process", domain.HealthCheck{Kind: "process", Interval: time.Second, Timeout: time.Second}, true, ""},
		{"http", domain.HealthCheck{Kind: "http", Target: "http://127.0.0.1:8080/health", Interval: time.Second, Timeout: 500 * time.Millisecond}, true, ""},
		{"exec", domain.HealthCheck{Kind: "exec", Target: "/usr/bin/healthcheck", Interval: time.Second, Timeout: 500 * time.Millisecond}, true, ""},
		{"relative exec", domain.HealthCheck{Kind: "exec", Target: "healthcheck", Interval: time.Second, Timeout: time.Second}, false, "health.target"},
		{"unclean exec", domain.HealthCheck{Kind: "exec", Target: "/usr/bin/../bin/check", Interval: time.Second, Timeout: time.Second}, false, "health.target"},
		{"process target", domain.HealthCheck{Kind: "process", Target: "unexpected", Interval: time.Second, Timeout: time.Second}, false, "health.target"},
		{"invalid URL", domain.HealthCheck{Kind: "http", Target: "file:///etc/passwd", Interval: time.Second, Timeout: time.Second}, false, "health.target"},
		{"URL credentials", domain.HealthCheck{Kind: "http", Target: "http://user:pass@127.0.0.1/", Interval: time.Second, Timeout: time.Second}, false, "health.target"},
		{"timeout exceeds interval", domain.HealthCheck{Kind: "process", Interval: time.Second, Timeout: 2 * time.Second}, false, "health"},
		{"interval too long", domain.HealthCheck{Kind: "process", Interval: 25 * time.Hour, Timeout: time.Second}, false, "health"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := nativeSpec()
			spec.Health = tc.check
			_, err := Validate(spec, caps)
			if tc.valid && err != nil {
				t.Fatalf("valid health check rejected: %v", err)
			}
			var admissionErr *Error
			if !tc.valid && (!errors.As(err, &admissionErr) || admissionErr.Field != tc.field || admissionErr.Code != CodeInvalidSpec) {
				t.Fatalf("health check error = %#v, want invalid %s", err, tc.field)
			}
		})
	}
}

func TestValidateReportsOptionalProviderDegradation(t *testing.T) {
	spec := nativeSpec()
	spec.Security.MemoryProvider = "memguard"
	spec.Security.MemoryProfile = "hardened"
	spec.Network.Provider = "vnet"
	spec.Network.Network = "production"
	result, err := Validate(spec, NativeCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Conditions) != 5 {
		t.Fatalf("want three resource and two optional-provider conditions, got %#v", result.Conditions)
	}
	if result.Conditions[0].Reason != "OptionalMemoryProviderUnavailable" || result.Conditions[1].Reason != "OptionalNetworkProviderUnavailable" {
		t.Fatalf("provider degradation is missing or misordered: %#v", result.Conditions)
	}
}

func TestValidateBondsRequireProtocolEvidenceBeforeReady(t *testing.T) {
	spec := nativeSpec()
	spec.Network.Provider = "vnet"
	spec.Network.Bonds = []domain.Bond{{Source: "backend", Destination: "database", Protocol: "tcp", Ports: []uint16{5432}}}
	result, err := Validate(spec, NativeCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	if !result.ReadinessBlocked {
		t.Fatal("unenforced Bond must block Ready")
	}
	if len(result.Conditions) != 5 || result.Conditions[1].Type != "NetworkPolicyEnforced" || result.Conditions[1].Status != "False" {
		t.Fatalf("expected explicit pending Bond enforcement condition: %#v", result.Conditions)
	}

	caps := NativeCapabilities()
	caps.NetworkProviders["vnet"] = NetworkProviderCapabilities{Available: true, EnforcesBonds: true, Protocols: map[string]bool{"tcp": true}}
	result, err = Validate(spec, caps)
	if err != nil {
		t.Fatal(err)
	}
	if result.ReadinessBlocked {
		t.Fatalf("advertised supported and enforced Bond should not block readiness: %#v", result.Conditions)
	}

	spec.Network.Required = true
	caps.NetworkProviders["vnet"] = NetworkProviderCapabilities{Available: true, EnforcesBonds: true, Protocols: map[string]bool{"udp": true}}
	if _, err := Validate(spec, caps); err == nil || !IsCode(err, CodeUnsupportedCapability) {
		t.Fatalf("required unsupported Bond protocol should reject admission, got %v", err)
	}
}

func TestValidateRejectsInvalidBondAndResourceFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
		field  string
	}{
		{"zero cpu", func(s *domain.AtomSpec) { s.Resources.CPUMilli = 0 }, "resources.cpu_millicores"},
		{"oversized memory", func(s *domain.AtomSpec) { s.Resources.MemoryBytes = maxMemoryRequest + 1 }, "resources.memory_bytes"},
		{"unsupported bond protocol", func(s *domain.AtomSpec) {
			s.Network.Bonds = []domain.Bond{{Source: "frontend", Destination: "backend", Protocol: "icmp", Ports: []uint16{1}}}
		}, "network.bonds[0].protocol"},
		{"zero bond port", func(s *domain.AtomSpec) {
			s.Network.Bonds = []domain.Bond{{Source: "frontend", Destination: "backend", Protocol: "tcp", Ports: []uint16{0}}}
		}, "network.bonds[0].ports"},
		{"bad artifact digest", func(s *domain.AtomSpec) { s.Digest = "sha256:bad" }, "digest"},
		{"missing signature digest", func(s *domain.AtomSpec) { s.Security.VerifySignature = true }, "digest"},
		{"unknown isolation enum", func(s *domain.AtomSpec) { s.Security.Isolation = "none" }, "security.isolation"},
		{"memory profile without provider", func(s *domain.AtomSpec) { s.Security.MemoryProfile = "hardened" }, "security.memory.profile"},
		{"invalid environment key", func(s *domain.AtomSpec) { s.Environment = map[string]string{"BAD-KEY": "value"} }, "environment"},
		{"duplicate provider allowlist entry", func(s *domain.AtomSpec) { s.Security.AllowedProviders = []string{"vnet", "vnet"} }, "security.allowed_providers"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := nativeSpec()
			tc.mutate(&spec)
			_, err := Validate(spec, NativeCapabilities())
			var admissionErr *Error
			if !errors.As(err, &admissionErr) || admissionErr.Code != CodeInvalidSpec || admissionErr.Field != tc.field {
				t.Fatalf("Validate() error = %#v, want invalid spec on %s", err, tc.field)
			}
		})
	}
}

func TestValidatePlacementConstraints(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*domain.AtomSpec)
	}{
		{"unsupported architecture", func(s *domain.AtomSpec) { s.Placement.Architectures = []string{"riscv64"} }},
		{"duplicate architectures", func(s *domain.AtomSpec) { s.Placement.Architectures = []string{"amd64", "amd64"} }},
		{"empty selector key", func(s *domain.AtomSpec) { s.Placement.NodeSelector = map[string]string{"": "value"} }},
		{"empty selector value", func(s *domain.AtomSpec) { s.Placement.NodeSelector = map[string]string{"kubernetes.io/arch": " "} }},
		{"invalid selector key", func(s *domain.AtomSpec) { s.Placement.NodeSelector = map[string]string{"invalid//key": "value"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := nativeSpec()
			tc.mutate(&spec)
			_, err := Validate(spec, NativeCapabilities())
			var admissionErr *Error
			if !errors.As(err, &admissionErr) || admissionErr.Code != CodeInvalidSpec || !strings.HasPrefix(admissionErr.Field, "placement") {
				t.Fatalf("Validate() error = %#v, want placement invalid error", err)
			}
		})
	}
	spec := nativeSpec()
	spec.Placement.Architectures = []string{"amd64", "arm64"}
	spec.Placement.NodeSelector = map[string]string{"kubernetes.io/arch": "amd64"}
	result, err := Validate(spec, NativeCapabilities())
	if err != nil {
		t.Fatalf("valid placement rejected: %v", err)
	}
	if !maps.Equal(result.Spec.Placement.NodeSelector, spec.Placement.NodeSelector) {
		t.Fatalf("selector changed: %#v", result.Spec.Placement.NodeSelector)
	}
}
