// Package scheduler builds deterministic, side-effect-free placement plans.
//
// BuildPlan filters nodes by Linux architecture, runtime, node labels, resource
// requests, and the workload's mandatory security/network requirements. It
// returns partial placements plus per-replica pending reasons when capacity is
// unavailable. Existing reservations are subtracted before scoring, and the
// returned reservations describe the additions a caller may commit together
// with assignments in its durable state transaction. BuildPlan does not
// reserve resources itself and therefore must not be used as a lock or a
// substitute for a transactional reservation write.
package scheduler

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/k18labs/atomik/internal/domain"
)

var (
	ErrInvalidSpec        = errors.New("invalid scheduling spec")
	ErrInvalidNode        = errors.New("invalid scheduler node")
	ErrInvalidReservation = errors.New("invalid resource reservation")
)

type Node struct {
	ID               string
	OperatingSystem  string
	Architecture     string
	Online           bool
	Runtimes         []domain.RuntimeKind
	Capacity         domain.ResourceRequest
	IsolationClasses []domain.IsolationClass
	Capabilities     map[string]bool
	MemoryProviders  []string
	NetworkProviders []string
	BondProtocols    []string
	StorageProviders []string
	Labels           map[string]string
	FailureDomain    string
}

// Reservation records resources already assigned on a node. Reservations
// from unknown nodes are rejected instead of being silently discarded.
type Reservation struct {
	NodeID     string
	AtomID     string
	Generation int64
	Replica    int
	Resources  domain.ResourceRequest
}

type Placement struct {
	Replica   int                    `json:"replica"`
	NodeID    string                 `json:"node_id"`
	Resources domain.ResourceRequest `json:"resources"`
	Score     float64                `json:"score"`
}

type PendingReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type PendingReplica struct {
	Replica int           `json:"replica"`
	Reason  PendingReason `json:"reason"`
}

type Plan struct {
	Placements []Placement      `json:"placements"`
	Pending    []PendingReplica `json:"pending"`
	Degraded   []string         `json:"degraded,omitempty"`
}

// BuildPlan filters nodes and greedily places replicas on the least-loaded
// eligible node. Ties use failure-domain spread (when requested), then stable
// node ID ordering. The same inputs always produce the same plan.
func BuildPlan(spec domain.AtomSpec, nodes []Node, reservations []Reservation) (Plan, error) {
	if err := validateSpec(spec); err != nil {
		return Plan{}, err
	}
	byID := make(map[string]Node, len(nodes))
	resources := spec.Resources.SchedulingReservation()
	for _, node := range nodes {
		if strings.TrimSpace(node.ID) == "" {
			return Plan{}, fmt.Errorf("%w: node ID is required", ErrInvalidNode)
		}
		if _, exists := byID[node.ID]; exists {
			return Plan{}, fmt.Errorf("%w: duplicate node ID %q", ErrInvalidNode, node.ID)
		}
		if node.Online && (node.Capacity.CPUMilli <= 0 || node.Capacity.MemoryBytes <= 0 || node.Capacity.PIDs < 0) {
			return Plan{}, fmt.Errorf("%w: online node %q must report positive CPU and memory capacity and nonnegative PID capacity", ErrInvalidNode, node.ID)
		}
		byID[node.ID] = node
	}

	used := make(map[string]domain.ResourceRequest, len(nodes))
	domainAssignments := make(map[string]int, len(nodes))
	for _, reservation := range reservations {
		node, exists := byID[reservation.NodeID]
		if !exists {
			return Plan{}, fmt.Errorf("%w: node %q does not exist", ErrInvalidReservation, reservation.NodeID)
		}
		if err := validateResources(reservation.Resources, true); err != nil {
			return Plan{}, fmt.Errorf("%w: %v", ErrInvalidReservation, err)
		}
		used[node.ID] = addResources(used[node.ID], reservation.Resources)
		domainAssignments[failureDomain(node)]++
	}

	plan := Plan{Placements: make([]Placement, 0, spec.Replicas), Pending: []PendingReplica{}}
	if optionalProvider := spec.Security.MemoryProvider; optionalProvider != "" && !spec.Security.MemoryRequired {
		if !anyNodeProvides(nodes, func(n Node) bool { return contains(n.MemoryProviders, optionalProvider) }) {
			plan.Degraded = append(plan.Degraded, fmt.Sprintf("optional memory provider %q is unavailable on registered supported Linux nodes; memory hardening is not enforced", optionalProvider))
		}
	}
	if provider := effectiveNetworkProvider(spec); provider != "" && !networkIsRequired(spec) {
		if !anyNodeProvides(nodes, func(n Node) bool { return contains(n.NetworkProviders, provider) }) {
			plan.Degraded = append(plan.Degraded, fmt.Sprintf("optional network provider %q is unavailable on registered supported Linux nodes; network policy is not enforced", provider))
		}
	}

	for replica := 0; replica < spec.Replicas; replica++ {
		candidates, failures := eligibleCandidates(spec, nodes, used)
		if len(candidates) == 0 {
			reason := bestFailure(nodes, failures)
			for pendingReplica := replica; pendingReplica < spec.Replicas; pendingReplica++ {
				plan.Pending = append(plan.Pending, PendingReplica{Replica: pendingReplica, Reason: reason})
			}
			break
		}
		sort.Slice(candidates, func(i, j int) bool {
			if spec.Placement.SpreadFailureDomains {
				left, right := domainAssignments[failureDomain(candidates[i].node)], domainAssignments[failureDomain(candidates[j].node)]
				if left != right {
					return left < right
				}
			}
			if candidates[i].score != candidates[j].score {
				return candidates[i].score < candidates[j].score
			}
			return candidates[i].node.ID < candidates[j].node.ID
		})
		chosen := candidates[0]
		plan.Placements = append(plan.Placements, Placement{Replica: replica, NodeID: chosen.node.ID, Resources: resources, Score: chosen.score})
		used[chosen.node.ID] = addResources(used[chosen.node.ID], resources)
		domainAssignments[failureDomain(chosen.node)]++
	}
	return plan, nil
}

func validateSpec(spec domain.AtomSpec) error {
	if strings.TrimSpace(spec.Name) == "" {
		return fmt.Errorf("%w: workload name is required", ErrInvalidSpec)
	}
	if spec.Replicas < 1 || spec.Replicas > 10000 {
		return fmt.Errorf("%w: replicas must be between 1 and 10000", ErrInvalidSpec)
	}
	if err := validateResources(spec.Resources, false); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if spec.Runtime == "" {
		return fmt.Errorf("%w: runtime is required", ErrInvalidSpec)
	}
	if spec.Security.Isolation != domain.IsolationTrusted && spec.Security.Isolation != domain.IsolationRestricted && spec.Security.Isolation != domain.IsolationStrong {
		return fmt.Errorf("%w: unsupported isolation class %q", ErrInvalidSpec, spec.Security.Isolation)
	}
	seen := make(map[string]struct{}, len(spec.Placement.Architectures))
	for _, architecture := range spec.Placement.Architectures {
		if architecture != "amd64" && architecture != "arm64" {
			return fmt.Errorf("%w: unsupported requested architecture %q; supported architectures are amd64 and arm64", ErrInvalidSpec, architecture)
		}
		if _, exists := seen[architecture]; exists {
			return fmt.Errorf("%w: duplicate requested architecture %q", ErrInvalidSpec, architecture)
		}
		seen[architecture] = struct{}{}
	}
	for key := range spec.Placement.NodeSelector {
		if strings.TrimSpace(key) == "" {
			return fmt.Errorf("%w: node selector key must not be empty", ErrInvalidSpec)
		}
	}
	if spec.Security.MemoryRequired && spec.Security.MemoryProvider == "" {
		return fmt.Errorf("%w: a required memory provider needs an explicit provider name", ErrInvalidSpec)
	}
	for _, provider := range []string{spec.Security.MemoryProvider, effectiveNetworkProvider(spec)} {
		if provider != "" && !providerAllowed(spec, provider) {
			return fmt.Errorf("%w: provider %q is not in security.allowed_providers", ErrInvalidSpec, provider)
		}
	}
	if networkIsRequired(spec) && effectiveNetworkProvider(spec) == "" {
		return fmt.Errorf("%w: a required network policy needs an explicit provider", ErrInvalidSpec)
	}
	if len(spec.Network.Bonds) > 0 && effectiveNetworkProvider(spec) == "" {
		return fmt.Errorf("%w: Bonds require an explicit network provider", ErrInvalidSpec)
	}
	return nil
}

func validateResources(resources domain.ResourceRequest, allowZero bool) error {
	if resources.CPUMilli < 0 || resources.MemoryBytes < 0 || resources.PIDs < 0 {
		return errors.New("resource values cannot be negative")
	}
	if !allowZero && (resources.CPUMilli == 0 || resources.MemoryBytes == 0) {
		return errors.New("positive CPU and memory requests are required")
	}
	return nil
}

type candidate struct {
	node  Node
	score float64
}

type failure struct {
	code    string
	message string
	count   int
}

func eligibleCandidates(spec domain.AtomSpec, nodes []Node, used map[string]domain.ResourceRequest) ([]candidate, []failure) {
	var candidates []candidate
	failures := make(map[string]failure)
	addFailure := func(code, message string) {
		f := failures[code]
		f.code, f.message, f.count = code, message, f.count+1
		failures[code] = f
	}
	for _, node := range nodes {
		if !node.Online {
			addFailure("node_not_ready", fmt.Sprintf("node %q is not ready", node.ID))
			continue
		}
		if node.OperatingSystem != "linux" || (node.Architecture != "amd64" && node.Architecture != "arm64") {
			addFailure("unsupported_platform", fmt.Sprintf("node %q is not a supported Linux amd64/arm64 node", node.ID))
			continue
		}
		if len(spec.Placement.Architectures) > 0 && !contains(spec.Placement.Architectures, node.Architecture) {
			addFailure("architecture_mismatch", fmt.Sprintf("node %q architecture %q is outside placement.architectures", node.ID, node.Architecture))
			continue
		}
		if !matchesSelector(node.Labels, spec.Placement.NodeSelector) {
			addFailure("node_selector_mismatch", fmt.Sprintf("node %q does not match placement.node_selector", node.ID))
			continue
		}
		if !contains(node.Runtimes, spec.Runtime) {
			addFailure("runtime_unavailable", fmt.Sprintf("node %q does not provide runtime %q", node.ID, spec.Runtime))
			continue
		}
		if reason := missingSecurityCapability(spec, node); reason != "" {
			addFailure(reason, securityMessage(reason, node, spec))
			continue
		}
		if provider := requiredNetworkProvider(spec); provider != "" && !contains(node.NetworkProviders, provider) {
			addFailure("required_network_provider_unavailable", fmt.Sprintf("node %q does not provide required network provider %q", node.ID, provider))
			continue
		}
		if requiredNetworkProvider(spec) == "atomik/linux-v1" && !node.Capabilities["network.bonds"] {
			addFailure("bond_enforcement_unavailable", fmt.Sprintf("node %q does not enforce the required network provider", node.ID))
			continue
		}
		if len(spec.Network.Bonds) > 0 && !node.Capabilities["network.bonds"] {
			addFailure("bond_enforcement_unavailable", fmt.Sprintf("node %q cannot enforce Bonds", node.ID))
			continue
		}
		if len(spec.Network.Bonds) > 0 {
			protocols := make(map[string]struct{}, len(node.BondProtocols))
			for _, protocol := range node.BondProtocols {
				protocols[strings.ToLower(strings.TrimSpace(protocol))] = struct{}{}
			}
			missing := ""
			for _, bond := range spec.Network.Bonds {
				_, protocol, validationErr := bond.ValidateFor(spec.ServiceIdentity())
				if validationErr != nil {
					missing = strings.ToLower(strings.TrimSpace(bond.Protocol))
				} else if _, ok := protocols[strings.ToLower(string(protocol))]; !ok {
					missing = strings.ToLower(string(protocol))
					break
				}
			}
			if missing != "" {
				addFailure("bond_protocol_unavailable", fmt.Sprintf("node %q cannot enforce %s Bonds", node.ID, missing))
				continue
			}
		}
		if len(spec.SecretRefs) > 0 && !node.Capabilities["secret_references"] {
			addFailure("secret_store_unavailable", fmt.Sprintf("node %q has no protected secret store", node.ID))
			continue
		}
		if !hasCapacity(node.Capacity, used[node.ID], spec.Resources.SchedulingReservation()) {
			addFailure("insufficient_resources", fmt.Sprintf("node %q lacks unreserved CPU, memory, or PID capacity", node.ID))
			continue
		}
		candidates = append(candidates, candidate{node: node, score: utilizationScore(node.Capacity, used[node.ID], spec.Resources.SchedulingReservation())})
	}
	result := make([]failure, 0, len(failures))
	for _, f := range failures {
		result = append(result, f)
	}
	return candidates, result
}

func missingSecurityCapability(spec domain.AtomSpec, node Node) string {
	if spec.Security.Isolation == domain.IsolationRestricted && !contains(node.IsolationClasses, domain.IsolationRestricted) {
		return "required_isolation_unavailable"
	}
	if spec.Security.Isolation == domain.IsolationStrong && !contains(node.IsolationClasses, domain.IsolationStrong) {
		return "required_isolation_unavailable"
	}
	if spec.Security.VerifySignature && !node.Capabilities["artifact.signature_verification"] {
		return "signature_verification_unavailable"
	}
	if provider := requiredMemoryProvider(spec); provider != "" && !contains(node.MemoryProviders, provider) {
		return "required_memory_provider_unavailable"
	}
	return ""
}

func securityMessage(code string, node Node, spec domain.AtomSpec) string {
	switch code {
	case "required_isolation_unavailable":
		return fmt.Sprintf("node %q cannot enforce required %q isolation", node.ID, spec.Security.Isolation)
	case "signature_verification_unavailable":
		return fmt.Sprintf("node %q cannot verify the required artifact signature", node.ID)
	case "required_memory_provider_unavailable":
		return fmt.Sprintf("node %q does not provide required memory provider %q", node.ID, requiredMemoryProvider(spec))
	default:
		return fmt.Sprintf("node %q lacks required security capability %q", node.ID, code)
	}
}

func bestFailure(nodes []Node, failures []failure) PendingReason {
	if len(nodes) == 0 {
		return PendingReason{Code: "no_nodes", Message: "no nodes are registered in the scheduling domain"}
	}
	if len(failures) == 0 {
		return PendingReason{Code: "no_eligible_nodes", Message: "no nodes satisfy this workload's constraints"}
	}
	priority := map[string]int{
		"required_isolation_unavailable":        100,
		"signature_verification_unavailable":    99,
		"required_memory_provider_unavailable":  98,
		"required_network_provider_unavailable": 97,
		"bond_enforcement_unavailable":          96,
		"runtime_unavailable":                   90,
		"architecture_mismatch":                 80,
		"unsupported_platform":                  79,
		"node_selector_mismatch":                70,
		"insufficient_resources":                60,
		"node_not_ready":                        50,
	}
	sort.Slice(failures, func(i, j int) bool {
		if failures[i].count != failures[j].count {
			return failures[i].count > failures[j].count
		}
		if priority[failures[i].code] != priority[failures[j].code] {
			return priority[failures[i].code] > priority[failures[j].code]
		}
		return failures[i].code < failures[j].code
	})
	return PendingReason{Code: failures[0].code, Message: failures[0].message}
}

func hasCapacity(capacity, used, requested domain.ResourceRequest) bool {
	return remainingAtLeast(capacity.CPUMilli, used.CPUMilli, requested.CPUMilli) &&
		remainingAtLeast(capacity.MemoryBytes, used.MemoryBytes, requested.MemoryBytes) &&
		remainingAtLeast(capacity.PIDs, used.PIDs, requested.PIDs)
}

func remainingAtLeast(capacity, used, requested int64) bool {
	return used <= capacity && requested <= capacity-used
}

func addResources(a, b domain.ResourceRequest) domain.ResourceRequest {
	return domain.ResourceRequest{
		CPUMilli:    saturatingAdd(a.CPUMilli, b.CPUMilli),
		MemoryBytes: saturatingAdd(a.MemoryBytes, b.MemoryBytes),
		PIDs:        saturatingAdd(a.PIDs, b.PIDs),
	}
}

func saturatingAdd(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}

func utilizationScore(capacity, used, requested domain.ResourceRequest) float64 {
	cpu := float64(used.CPUMilli+requested.CPUMilli) / float64(capacity.CPUMilli)
	memory := float64(used.MemoryBytes+requested.MemoryBytes) / float64(capacity.MemoryBytes)
	score := cpu*0.5 + memory*0.5
	if requested.PIDs > 0 && capacity.PIDs > 0 {
		pids := float64(used.PIDs+requested.PIDs) / float64(capacity.PIDs)
		score = score*0.9 + pids*0.1
	}
	return score
}

func matchesSelector(labels, selector map[string]string) bool {
	for key, want := range selector {
		if got, ok := labels[key]; !ok || got != want {
			return false
		}
	}
	return true
}

func failureDomain(node Node) string {
	if node.FailureDomain != "" {
		return node.FailureDomain
	}
	return node.ID
}

func contains[T comparable](values []T, target T) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func anyNodeProvides(nodes []Node, predicate func(Node) bool) bool {
	for _, node := range nodes {
		if node.Online && node.OperatingSystem == "linux" && (node.Architecture == "amd64" || node.Architecture == "arm64") && predicate(node) {
			return true
		}
	}
	return false
}

func requiredMemoryProvider(spec domain.AtomSpec) string {
	if spec.Security.MemoryRequired {
		return spec.Security.MemoryProvider
	}
	return ""
}

func effectiveNetworkProvider(spec domain.AtomSpec) string {
	if spec.Network.Provider != "" {
		return spec.Network.Provider
	}
	return spec.Security.NetworkProvider
}

func requiredNetworkProvider(spec domain.AtomSpec) string {
	if networkIsRequired(spec) || len(spec.Network.Bonds) > 0 || effectiveNetworkProvider(spec) == "atomik/linux-v1" {
		return effectiveNetworkProvider(spec)
	}
	return ""
}

func networkIsRequired(spec domain.AtomSpec) bool {
	return spec.Network.Required || spec.Security.NetworkRequired
}

func providerAllowed(spec domain.AtomSpec, provider string) bool {
	if len(spec.Security.AllowedProviders) == 0 {
		return true
	}
	return contains(spec.Security.AllowedProviders, provider)
}
