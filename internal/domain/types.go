// Package domain contains the implementation-neutral Atomik object model.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const CurrentSchemaVersion = 1

type RuntimeKind string

const (
	RuntimeNative  RuntimeKind = "native"
	RuntimeOCI     RuntimeKind = "oci"
	RuntimeWASM    RuntimeKind = "wasm"
	RuntimeMicroVM RuntimeKind = "microvm"
)

type IsolationClass string

const (
	IsolationTrusted    IsolationClass = "trusted"
	IsolationRestricted IsolationClass = "restricted"
	IsolationStrong     IsolationClass = "strong"
)

// AtomSpec is immutable desired workload configuration. Runtime is explicit so
// an unsupported provider can be rejected instead of guessed or downgraded.
type AtomSpec struct {
	SchemaVersion  int                  `json:"schema_version"`
	Name           string               `json:"name"`
	Namespace      string               `json:"namespace,omitempty"`
	Runtime        RuntimeKind          `json:"runtime"`
	Artifact       string               `json:"artifact"`
	Replicas       int                  `json:"replicas"`
	Resources      ResourceRequest      `json:"resources"`
	Placement      PlacementConstraints `json:"placement,omitempty"`
	Suspended      bool                 `json:"suspended,omitempty"`
	Security       SecurityContract     `json:"security"`
	Health         HealthCheck          `json:"health,omitempty"`
	Restart        RestartPolicy        `json:"restart,omitempty"`
	Network        NetworkRequirement   `json:"network,omitempty"`
	Deployment     DeploymentPolicy     `json:"deployment,omitempty"`
	Volumes        []VolumeClaim        `json:"volumes,omitempty"`
	Environment    map[string]string    `json:"environment,omitempty"`
	SecretRefs     map[string]string    `json:"secret_refs,omitempty"`
	SecretEnvKeys  []string             `json:"-"`
	Args           []string             `json:"args,omitempty"`
	WorkingDir     string               `json:"working_dir,omitempty"`
	Digest         string               `json:"digest,omitempty"`
	RuntimeOwnerID string               `json:"-" toml:"-"`
}

// VolumeClaim names persistent local storage and its in-container mount point.
// Host paths are derived by the selected runtime and never come from manifests.
type VolumeClaim struct {
	Name      string `json:"name"`
	MountPath string `json:"mount_path"`
}

type ResourceRequest struct {
	CPUMilli    int64           `json:"cpu_millicores"`
	MemoryBytes int64           `json:"memory_bytes"`
	PIDs        int64           `json:"pids,omitempty"`
	Limits      *ResourceLimits `json:"limits,omitempty"`
}

// ResourceLimits are hard runtime-enforced ceilings. They are separate from
// ResourceRequest, which is used only for scheduling capacity decisions.
type ResourceLimits struct {
	CPUMilli    int64 `json:"cpu_millicores,omitempty"`
	MemoryBytes int64 `json:"memory_bytes,omitempty"`
	PIDs        int64 `json:"pids,omitempty"`
}

// SchedulingReservation returns the capacity that must be held for one
// replica. A configured hard limit reserves at least that ceiling, preventing
// the scheduler from overcommitting resources the process may consume.
func (r ResourceRequest) SchedulingReservation() ResourceRequest {
	reserved := ResourceRequest{CPUMilli: r.CPUMilli, MemoryBytes: r.MemoryBytes, PIDs: r.PIDs}
	if r.Limits == nil {
		return reserved
	}
	if r.Limits.CPUMilli > reserved.CPUMilli {
		reserved.CPUMilli = r.Limits.CPUMilli
	}
	if r.Limits.MemoryBytes > reserved.MemoryBytes {
		reserved.MemoryBytes = r.Limits.MemoryBytes
	}
	if r.Limits.PIDs > reserved.PIDs {
		reserved.PIDs = r.Limits.PIDs
	}
	return reserved
}

// PlacementConstraints narrows the nodes on which a workload may run. An
// empty constraint means that any otherwise eligible supported node may run it.
type PlacementConstraints struct {
	Architectures        []string          `json:"architectures,omitempty"`
	NodeSelector         map[string]string `json:"node_selector,omitempty"`
	SpreadFailureDomains bool              `json:"spread_failure_domains,omitempty"`
}

type SecurityContract struct {
	Isolation        IsolationClass `json:"isolation"`
	VerifySignature  bool           `json:"verify_signature"`
	SignaturePath    string         `json:"signature_path,omitempty"`
	Privileged       bool           `json:"privileged"`
	MemoryProvider   string         `json:"memory_provider,omitempty"`
	MemoryProfile    string         `json:"memory_profile,omitempty"`
	MemoryRequired   bool           `json:"memory_required,omitempty"`
	NetworkProvider  string         `json:"network_provider,omitempty"`
	NetworkRequired  bool           `json:"network_required,omitempty"`
	AllowedProviders []string       `json:"allowed_providers,omitempty"`
}

type HealthCheck struct {
	Kind             string        `json:"kind,omitempty"` // "process", "http", or "exec"
	Target           string        `json:"target,omitempty"`
	Interval         time.Duration `json:"interval,omitempty"`
	Timeout          time.Duration `json:"timeout,omitempty"`
	FailureThreshold int           `json:"failure_threshold,omitempty"`
}

type RestartPolicy struct {
	Mode          string `json:"mode,omitempty"` // "never", "on-failure", "always"
	MaxRetries    int    `json:"max_retries,omitempty"`
	BackoffMillis int64  `json:"backoff_millis,omitempty"`
}

type NetworkRequirement struct {
	Provider string `json:"provider,omitempty"`
	Network  string `json:"network,omitempty"`
	Required bool   `json:"required,omitempty"`
	Public   bool   `json:"public,omitempty"`
	Bonds    []Bond `json:"bonds,omitempty"`
}

// ServiceIdentity is the stable namespace/name identity used in Bond policy.
type ServiceIdentity struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

var serviceNamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidServiceName(value string) bool {
	return serviceNamePattern.MatchString(value)
}

func ParseServiceIdentity(value string) (ServiceIdentity, error) {
	namespace, name, qualified := strings.Cut(value, "/")
	if !qualified || !ValidServiceName(namespace) || !ValidServiceName(name) {
		return ServiceIdentity{}, fmt.Errorf("must be a lowercase namespace/name service identity")
	}
	return ServiceIdentity{Namespace: namespace, Name: name}, nil
}

func (id ServiceIdentity) String() string {
	return id.Namespace + "/" + id.Name
}

func (spec AtomSpec) ServiceIdentity() ServiceIdentity {
	namespace := spec.Namespace
	if namespace == "" {
		namespace = "default"
	}
	return ServiceIdentity{Namespace: namespace, Name: spec.Name}
}

type BondProtocol string

const (
	BondTCP BondProtocol = "tcp"
	BondUDP BondProtocol = "udp"
)

type Bond struct {
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Protocol    string   `json:"protocol"`
	Ports       []uint16 `json:"ports"`
}

// BondValidationError identifies the field shared by admission and provider validation.
type BondValidationError struct {
	Field   string
	Message string
}

func (e *BondValidationError) Error() string { return e.Field + ": " + e.Message }

// ValidateFor checks the declared source and returns the validated destination
// and protocol. Port order and duplicates do not affect the meaning of a Bond.
func (b Bond) ValidateFor(source ServiceIdentity) (ServiceIdentity, BondProtocol, *BondValidationError) {
	declaredSource, err := ParseServiceIdentity(b.Source)
	if err != nil {
		return ServiceIdentity{}, "", &BondValidationError{Field: "source", Message: err.Error()}
	}
	if declaredSource != source {
		return ServiceIdentity{}, "", &BondValidationError{Field: "source", Message: "must identify the declaring Atom as " + source.String()}
	}
	destination, err := ParseServiceIdentity(b.Destination)
	if err != nil {
		return ServiceIdentity{}, "", &BondValidationError{Field: "destination", Message: err.Error()}
	}
	protocol := BondProtocol(strings.ToLower(b.Protocol))
	if protocol != BondTCP && protocol != BondUDP {
		return ServiceIdentity{}, "", &BondValidationError{Field: "protocol", Message: "must be tcp or udp"}
	}
	if len(b.Ports) == 0 {
		return ServiceIdentity{}, "", &BondValidationError{Field: "ports", Message: "must contain at least one port"}
	}
	for _, port := range b.Ports {
		if port == 0 {
			return ServiceIdentity{}, "", &BondValidationError{Field: "ports", Message: "port 0 is not valid"}
		}
	}
	return destination, protocol, nil
}

type DeploymentPolicy struct {
	Strategy          string `json:"strategy,omitempty"`
	MaxUnavailable    int    `json:"max_unavailable,omitempty"`
	RollbackOnFailure bool   `json:"rollback_on_failure,omitempty"`
}

type ObjectMeta struct {
	ID              string    `json:"id"`
	Namespace       string    `json:"namespace"`
	Name            string    `json:"name"`
	Generation      int64     `json:"generation"`
	ResourceVersion int64     `json:"resource_version"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type Phase string

const (
	PhasePending   Phase = "Pending"
	PhaseAssigned  Phase = "Assigned"
	PhasePreparing Phase = "Preparing"
	PhaseRunning   Phase = "Running"
	PhaseReady     Phase = "Ready"
	PhaseDraining  Phase = "Draining"
	PhaseFailed    Phase = "Failed"
	PhaseStopped   Phase = "Stopped"
)

type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"last_transition_time"`
}

type AtomStatus struct {
	ObservedGeneration int64          `json:"observed_generation"`
	Phase              Phase          `json:"phase"`
	Conditions         []Condition    `json:"conditions,omitempty"`
	ReadyReplicas      int            `json:"ready_replicas"`
	DesiredReplicas    int            `json:"desired_replicas"`
	Reason             string         `json:"reason,omitempty"`
	LastTransitionTime time.Time      `json:"last_transition_time"`
	Rollout            *RolloutStatus `json:"rollout,omitempty"`
}

// RolloutStatus is the durable, user-visible progress of a staged revision
// change. It is stored with AtomStatus so progress survives daemon restarts.
// The controller must not report completion until every desired replica for
// TargetGeneration is ready and old-generation replicas are confirmed stopped.
type RolloutStatus struct {
	PreviousGeneration int64     `json:"previous_generation"`
	TargetGeneration   int64     `json:"target_generation"`
	DesiredReplicas    int       `json:"desired_replicas"`
	UpdatedReplicas    int       `json:"updated_replicas"`
	ReadyReplicas      int       `json:"ready_replicas"`
	OldReplicas        int       `json:"old_replicas"`
	Phase              string    `json:"phase"`
	Reason             string    `json:"reason,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type Atom struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     AtomSpec   `json:"spec"`
	Status   AtomStatus `json:"status"`
}

type Revision struct {
	ID             string          `json:"id"`
	AtomID         string          `json:"atom_id"`
	Number         int64           `json:"number"`
	Digest         string          `json:"digest"`
	Spec           json.RawMessage `json:"spec"`
	CreatedAt      time.Time       `json:"created_at"`
	CreatedBy      string          `json:"created_by,omitempty"`
	RollbackTarget int64           `json:"rollback_target,omitempty"`
}

func DigestSpec(spec AtomSpec) (string, error) {
	b, err := json.Marshal(spec)
	if err != nil {
		return "", fmt.Errorf("encode spec: %w", err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
