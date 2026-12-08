package config

import (
	"strings"
	"testing"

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
[health]
interval = "10s"
timeout = "2s"
[deployment]
strategy = "rolling"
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
	if result.Spec.Health.Interval.String() != "10s" || result.Spec.Health.Timeout.String() != "2s" {
		t.Fatalf("unexpected health values: %#v", result.Spec.Health)
	}
	if len(result.Degraded) != 1 || !strings.Contains(result.Degraded[0], "not enforced") {
		t.Fatalf("expected explicit network degradation, got %#v", result.Degraded)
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
	if _, err := Parse(strings.NewReader(manifest)); err == nil || !strings.Contains(err.Error(), "not sandboxes") {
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
