package scheduler

import (
	"errors"
	"testing"

	"github.com/k18labs/atomik/internal/domain"
)

func workload() domain.AtomSpec {
	return domain.AtomSpec{
		SchemaVersion: 1,
		Name:          "web",
		Runtime:       domain.RuntimeNative,
		Replicas:      1,
		Resources:     domain.ResourceRequest{CPUMilli: 500, MemoryBytes: 128 << 20},
		Security:      domain.SecurityContract{Isolation: domain.IsolationTrusted},
	}
}

func node(id, architecture, zone string) Node {
	return Node{
		ID:               id,
		OperatingSystem:  "linux",
		Architecture:     architecture,
		Online:           true,
		Runtimes:         []domain.RuntimeKind{domain.RuntimeNative},
		Capacity:         domain.ResourceRequest{CPUMilli: 2000, MemoryBytes: 1 << 30, PIDs: 100},
		IsolationClasses: []domain.IsolationClass{domain.IsolationTrusted},
		Capabilities:     map[string]bool{},
		FailureDomain:    zone,
		Labels:           map[string]string{"region": "us-east", "tier": "edge"},
	}
}

func TestBuildPlanEmptyNodesReturnsActionablePendingReplicas(t *testing.T) {
	spec := workload()
	spec.Replicas = 2
	plan, err := BuildPlan(spec, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 0 || len(plan.Pending) != 2 {
		t.Fatalf("unexpected empty-node plan: %#v", plan)
	}
	for index, pending := range plan.Pending {
		if pending.Replica != index || pending.Reason.Code != "no_nodes" {
			t.Fatalf("unexpected pending replica: %#v", pending)
		}
	}
}

func TestSecretReferencesOnlyScheduleToNodesWithProtectedStore(t *testing.T) {
	spec := workload()
	spec.SecretRefs = map[string]string{"API_TOKEN": "secret://backend-api-v1"}
	plain := node("plain", "amd64", "zone-a")
	plan, err := BuildPlan(spec, []Node{plain}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 0 || len(plan.Pending) != 1 || plan.Pending[0].Reason.Code != "secret_store_unavailable" {
		t.Fatalf("node without protected secret store was scheduled: %#v", plan)
	}
	capable := node("secret-capable", "amd64", "zone-a")
	capable.Capabilities["secret_references"] = true
	plan, err = BuildPlan(spec, []Node{plain, capable}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || plan.Placements[0].NodeID != "secret-capable" {
		t.Fatalf("secret reference did not select a capable node: %#v", plan)
	}
}

func TestHardLimitsReserveCapacityAbovePlacementRequests(t *testing.T) {
	spec := workload()
	spec.Replicas = 2
	spec.Resources.Limits = &domain.ResourceLimits{CPUMilli: 750, MemoryBytes: 600 << 20, PIDs: 20}
	n := node("n1", "amd64", "zone-a")
	n.Capacity = domain.ResourceRequest{CPUMilli: 1000, MemoryBytes: 1 << 30, PIDs: 30}
	plan, err := BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || len(plan.Pending) != 1 {
		t.Fatalf("expected limit-based capacity to fit only one replica: %#v", plan)
	}
	reserved := plan.Placements[0].Resources
	if reserved.CPUMilli != 750 || reserved.MemoryBytes != 600<<20 || reserved.PIDs != 20 || reserved.Limits != nil {
		t.Fatalf("placement reservation should use hard limits while retaining request-only reservation semantics: %#v", reserved)
	}
}

func TestBuildPlanFiltersUnsupportedPlatformArchitectureRuntimeAndSelector(t *testing.T) {
	spec := workload()
	spec.Placement.Architectures = []string{"arm64"}
	spec.Placement.NodeSelector = map[string]string{"region": "eu-west"}
	unsupportedOS := node("win", "arm64", "zone-a")
	unsupportedOS.OperatingSystem = "windows"
	wrongArchitecture := node("amd", "amd64", "zone-b")
	wrongArchitecture.Labels["region"] = "eu-west"
	wrongRuntime := node("wasm", "arm64", "zone-c")
	wrongRuntime.Runtimes = []domain.RuntimeKind{domain.RuntimeWASM}
	wrongRuntime.Labels["region"] = "eu-west"
	plan, err := BuildPlan(spec, []Node{unsupportedOS, wrongArchitecture, wrongRuntime}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 0 || len(plan.Pending) != 1 {
		t.Fatalf("unexpected placement: %#v", plan)
	}
	if got := plan.Pending[0].Reason.Code; got != "runtime_unavailable" {
		t.Fatalf("pending reason = %q, want runtime_unavailable", got)
	}

	wrongArchitecture = node("amd", "amd64", "zone-b")
	wrongArchitecture.Labels["region"] = "us-east"
	plan, err = BuildPlan(spec, []Node{wrongArchitecture}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "architecture_mismatch" {
		t.Fatalf("pending reason = %#v, want architecture_mismatch", plan.Pending[0].Reason)
	}

	spec.Placement.Architectures = nil
	plan, err = BuildPlan(spec, []Node{node("selector", "arm64", "zone-a")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "node_selector_mismatch" {
		t.Fatalf("pending reason = %#v, want node_selector_mismatch", plan.Pending[0].Reason)
	}
}

func TestBuildPlanRejectsUnsupportedRequestedArchitecture(t *testing.T) {
	spec := workload()
	spec.Placement.Architectures = []string{"riscv64"}
	_, err := BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil)
	if !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("BuildPlan error = %v, want ErrInvalidSpec", err)
	}
}

func TestBuildPlanFiltersRequiredSecurityAndNetworkCapabilities(t *testing.T) {
	spec := workload()
	spec.Security.Isolation = domain.IsolationRestricted
	plan, err := BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "required_isolation_unavailable" {
		t.Fatalf("pending reason = %#v, want required isolation", plan.Pending[0].Reason)
	}

	spec = workload()
	spec.Security.VerifySignature = true
	plan, err = BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "signature_verification_unavailable" {
		t.Fatalf("pending reason = %#v, want signature verification", plan.Pending[0].Reason)
	}
	capable := node("signature-capable", "amd64", "zone-a")
	capable.Capabilities["artifact.signature_verification"] = true
	plan, err = BuildPlan(spec, []Node{capable}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || plan.Placements[0].NodeID != "signature-capable" || len(plan.Pending) != 0 {
		t.Fatalf("signature-capable node did not receive placement: %#v", plan)
	}

	spec = workload()
	spec.Network.Required = true
	spec.Network.Provider = "vnet"
	plan, err = BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "required_network_provider_unavailable" {
		t.Fatalf("pending reason = %#v, want required network provider", plan.Pending[0].Reason)
	}

	spec.Network = domain.NetworkRequirement{Provider: "vnet", Bonds: []domain.Bond{{Source: "web", Destination: "db", Protocol: "tcp", Ports: []uint16{5432}}}}
	n := node("n1", "amd64", "z1")
	n.NetworkProviders = []string{"vnet"}
	plan, err = BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Pending[0].Reason.Code != "bond_enforcement_unavailable" {
		t.Fatalf("pending reason = %#v, want Bond enforcement", plan.Pending[0].Reason)
	}
}

func TestBuildPlanRequiresAdvertisedBondProtocol(t *testing.T) {
	spec := workload()
	spec.Network = domain.NetworkRequirement{Provider: "atomik/linux-v1", Bonds: []domain.Bond{{Source: "default/web", Destination: "storage/db", Protocol: "TCP", Ports: []uint16{5432}}}}
	n := node("bond-node", "amd64", "zone-a")
	n.NetworkProviders = []string{"atomik/linux-v1"}
	n.Capabilities["network.bonds"] = true
	n.BondProtocols = []string{"udp"}
	plan, err := BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 0 || len(plan.Pending) != 1 || plan.Pending[0].Reason.Code != "bond_protocol_unavailable" {
		t.Fatalf("node without TCP enforcement was scheduled: %#v", plan)
	}
	n.BondProtocols = []string{"tcp", "udp"}
	plan, err = BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || len(plan.Pending) != 0 {
		t.Fatalf("capable node was not scheduled: %#v", plan)
	}
}

func TestBuildPlanRequiresEnforcementForExplicitRequiredProvider(t *testing.T) {
	spec := workload()
	spec.Network = domain.NetworkRequirement{Provider: "atomik/linux-v1", Required: true}
	n := node("provider-node", "amd64", "zone-a")
	n.NetworkProviders = []string{"atomik/linux-v1"}
	plan, err := BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 0 || len(plan.Pending) != 1 || plan.Pending[0].Reason.Code != "bond_enforcement_unavailable" {
		t.Fatalf("required provider was scheduled without enforcement: %#v", plan)
	}
	n.Capabilities["network.bonds"] = true
	plan, err = BuildPlan(spec, []Node{n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || len(plan.Pending) != 0 {
		t.Fatalf("enforcing provider node was not scheduled: %#v", plan)
	}
}

func TestBuildPlanMarksOptionalProviderDegraded(t *testing.T) {
	spec := workload()
	spec.Security.MemoryProvider = "memguard"
	spec.Network.Provider = "vnet"
	plan, err := BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || len(plan.Degraded) != 2 {
		t.Fatalf("optional providers should be degraded without blocking trusted placement: %#v", plan)
	}
}

func TestBuildPlanTracksReservationsAndReportsResourceExhaustion(t *testing.T) {
	spec := workload()
	spec.Replicas = 3
	spec.Resources = domain.ResourceRequest{CPUMilli: 700, MemoryBytes: 200 << 20}
	n := node("n1", "amd64", "zone-a")
	plan, err := BuildPlan(spec, []Node{n}, []Reservation{{NodeID: "n1", Resources: domain.ResourceRequest{CPUMilli: 1000, MemoryBytes: 700 << 20}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Placements) != 1 || len(plan.Pending) != 2 {
		t.Fatalf("resource accounting produced wrong plan: %#v", plan)
	}
	if plan.Pending[0].Reason.Code != "insufficient_resources" || plan.Pending[0].Replica != 1 {
		t.Fatalf("wrong pending reason: %#v", plan.Pending[0])
	}
}

func TestBuildPlanBalancesLoadAndFailureDomainsDeterministically(t *testing.T) {
	spec := workload()
	spec.Replicas = 4
	spec.Placement.SpreadFailureDomains = true
	nodes := []Node{node("node-b", "arm64", "zone-b"), node("node-a", "amd64", "zone-a")}
	want := []string{"node-a", "node-b", "node-a", "node-b"}
	for iteration := 0; iteration < 10; iteration++ {
		plan, err := BuildPlan(spec, nodes, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Placements) != len(want) {
			t.Fatalf("unexpected partial plan: %#v", plan)
		}
		for i := range want {
			if plan.Placements[i].NodeID != want[i] {
				t.Fatalf("iteration %d replica %d placed on %q, want %q", iteration, i, plan.Placements[i].NodeID, want[i])
			}
		}
	}

	spec.Placement.SpreadFailureDomains = false
	plan, err := BuildPlan(spec, nodes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Placements[0].NodeID != "node-a" || plan.Placements[1].NodeID != "node-b" {
		t.Fatalf("balanced placement should be stable across ties: %#v", plan.Placements)
	}
}

func TestBuildPlanRejectsMissingRequiredProviderAndInvalidReservations(t *testing.T) {
	spec := workload()
	spec.Security.MemoryRequired = true
	if _, err := BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, nil); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("missing required provider error = %v", err)
	}

	spec = workload()
	_, err := BuildPlan(spec, []Node{node("n1", "amd64", "z1")}, []Reservation{{NodeID: "missing"}})
	if !errors.Is(err, ErrInvalidReservation) {
		t.Fatalf("unknown reservation node error = %v", err)
	}
}
