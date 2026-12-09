// Package config validates Atomik workload manifests and agent settings.
package config

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/k18labs/atomik/internal/admission"
	"github.com/k18labs/atomik/internal/domain"
	"github.com/k18labs/atomik/internal/network"
)

// AgentNetworkOptions holds operator settings for the node-local Bonds provider.
type AgentNetworkOptions struct {
	Enabled         bool
	UnderlayAddress string
	ListenPort      int
	OverlayCIDR     string
	StateDir        string
	WorkloadUID     uint
	WorkloadGID     uint
}

func (options AgentNetworkOptions) Validate() (network.Config, error) {
	if !options.Enabled {
		if options != (AgentNetworkOptions{}) {
			return network.Config{}, fmt.Errorf("Bonds settings require --enable-bonds")
		}
		return network.Config{}, nil
	}
	if options.WorkloadUID == 0 || options.WorkloadGID == 0 || options.WorkloadUID >= uint(^uint32(0)) || options.WorkloadGID >= uint(^uint32(0)) {
		return network.Config{}, fmt.Errorf("--bond-workload-uid and --bond-workload-gid must be dedicated nonzero Linux IDs")
	}
	address, err := netip.ParseAddr(options.UnderlayAddress)
	if err != nil || !address.IsGlobalUnicast() || address.Is4In6() || address.Zone() != "" {
		return network.Config{}, fmt.Errorf("--bond-underlay-address must be an explicit unicast IP address")
	}
	if options.ListenPort < 1 || options.ListenPort > 65535 {
		return network.Config{}, fmt.Errorf("--bond-listen-port must be between 1 and 65535")
	}
	prefix, err := netip.ParsePrefix(options.OverlayCIDR)
	if err != nil {
		return network.Config{}, fmt.Errorf("--bond-overlay-cidr: %w", err)
	}
	if err := network.ValidateOverlayPrefix(prefix); err != nil {
		return network.Config{}, fmt.Errorf("--bond-overlay-cidr: %w", err)
	}
	if !filepath.IsAbs(options.StateDir) {
		return network.Config{}, fmt.Errorf("--bond-state-dir must be an absolute path to a private directory")
	}
	return network.Config{
		NodeID:          "",
		UnderlayAddress: address,
		ListenPort:      uint16(options.ListenPort),
		OverlayCIDR:     prefix,
		StateDir:        filepath.Clean(options.StateDir),
	}, nil
}

// Result contains the validated desired specification and optional integrations
// which are configured but unavailable in this build. Degraded integrations
// are never reported as enforced.
type Result struct {
	Spec             domain.AtomSpec
	Degraded         []string
	ReadinessBlocked bool
}

type manifest struct {
	SchemaVersion int                 `toml:"schema_version"`
	Atom          *atomManifest       `toml:"atom"`
	Resources     *resourceManifest   `toml:"resources"`
	Security      *securityManifest   `toml:"security"`
	Network       *networkManifest    `toml:"network"`
	Placement     *placementManifest  `toml:"placement"`
	Health        *healthManifest     `toml:"health"`
	Restart       *restartManifest    `toml:"restart"`
	Deployment    *deploymentManifest `toml:"deployment"`
	Volumes       []volumeManifest    `toml:"volumes"`
}

type volumeManifest struct {
	Name      string `toml:"name"`
	MountPath string `toml:"mount_path"`
}

type atomManifest struct {
	Name        string            `toml:"name"`
	Namespace   string            `toml:"namespace"`
	Runtime     string            `toml:"runtime"`
	Artifact    string            `toml:"artifact"`
	Replicas    int               `toml:"replicas"`
	Args        []string          `toml:"args"`
	WorkingDir  string            `toml:"working_dir"`
	Environment map[string]string `toml:"environment"`
	SecretRefs  map[string]string `toml:"secret_refs"`
	Digest      string            `toml:"digest"`
}

type resourceManifest struct {
	CPUMilli    int64                  `toml:"cpu_millicores"`
	MemoryBytes int64                  `toml:"memory_bytes"`
	PIDs        int64                  `toml:"pids"`
	Limits      *resourceLimitManifest `toml:"limits"`
}

type resourceLimitManifest struct {
	CPUMilli    int64 `toml:"cpu_millicores"`
	MemoryBytes int64 `toml:"memory_bytes"`
	PIDs        int64 `toml:"pids"`
}

type securityManifest struct {
	Isolation        string                  `toml:"isolation"`
	VerifySignature  bool                    `toml:"verify_signature"`
	SignaturePath    string                  `toml:"signature_path"`
	Privileged       bool                    `toml:"privileged"`
	AllowedProviders []string                `toml:"allowed_providers"`
	Memory           *memorySecurityManifest `toml:"memory"`
}

type memorySecurityManifest struct {
	Provider string `toml:"provider"`
	Profile  string `toml:"profile"`
	Required bool   `toml:"required"`
}

type networkManifest struct {
	Provider string         `toml:"provider"`
	Network  string         `toml:"network"`
	Required bool           `toml:"required"`
	Public   bool           `toml:"public"`
	Bonds    []bondManifest `toml:"bonds"`
}

type placementManifest struct {
	Architectures        []string          `toml:"architectures"`
	NodeSelector         map[string]string `toml:"node_selector"`
	SpreadFailureDomains bool              `toml:"spread_failure_domains"`
}

type bondManifest struct {
	Source      string   `toml:"source"`
	Destination string   `toml:"destination"`
	Protocol    string   `toml:"protocol"`
	Ports       []uint16 `toml:"ports"`
}

type healthManifest struct {
	Kind             string `toml:"kind"`
	Target           string `toml:"target"`
	Interval         string `toml:"interval"`
	Timeout          string `toml:"timeout"`
	FailureThreshold int    `toml:"failure_threshold"`
}

type restartManifest struct {
	Mode          string `toml:"mode"`
	MaxRetries    int    `toml:"max_retries"`
	BackoffMillis int64  `toml:"backoff_millis"`
}

type deploymentManifest struct {
	Strategy          string `toml:"strategy"`
	MaxUnavailable    int    `toml:"max_unavailable"`
	RollbackOnFailure bool   `toml:"rollback_on_failure"`
}

// LoadFile reads, strictly decodes, and validates a TOML manifest.
func LoadFile(path string) (Result, error) {
	return LoadFileWithCapabilities(path, admission.NativeCapabilities())
}

// LoadFileWithCapabilities reads and validates a manifest against the
// explicitly selected runtime capabilities available to its caller.
func LoadFileWithCapabilities(path string, capabilities admission.Capabilities) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open manifest %q: %w", path, err)
	}
	defer f.Close()
	return parseWithCapabilities(f, capabilities)
}

// Parse decodes and validates one TOML manifest. Unknown keys are errors so
// misspelled security or resource settings cannot silently be ignored.
func Parse(r io.Reader) (Result, error) {
	return parseWithCapabilities(r, admission.NativeCapabilities())
}

func parseWithCapabilities(r io.Reader, capabilities admission.Capabilities) (Result, error) {
	var raw manifest
	metadata, err := toml.NewDecoder(r).Decode(&raw)
	if err != nil {
		return Result{}, fmt.Errorf("decode manifest: %w", err)
	}
	if unknown := metadata.Undecoded(); len(unknown) > 0 {
		return Result{}, fmt.Errorf("unknown manifest field %q", unknown[0].String())
	}
	return validate(raw, capabilities)
}

func validate(m manifest, capabilities admission.Capabilities) (Result, error) {
	if m.Atom == nil {
		return Result{}, fmt.Errorf("[atom] is required")
	}
	if m.Resources == nil {
		return Result{}, fmt.Errorf("[resources] is required")
	}
	if m.Security == nil {
		return Result{}, fmt.Errorf("[security] is required")
	}

	a, r, security := m.Atom, m.Resources, m.Security
	resourceRequest := domain.ResourceRequest{CPUMilli: r.CPUMilli, MemoryBytes: r.MemoryBytes, PIDs: r.PIDs}
	if r.Limits != nil {
		resourceRequest.Limits = &domain.ResourceLimits{CPUMilli: r.Limits.CPUMilli, MemoryBytes: r.Limits.MemoryBytes, PIDs: r.Limits.PIDs}
	}
	spec := domain.AtomSpec{
		SchemaVersion: m.SchemaVersion,
		Name:          a.Name,
		Namespace:     a.Namespace,
		Runtime:       domain.RuntimeKind(a.Runtime),
		Artifact:      a.Artifact,
		Replicas:      a.Replicas,
		Resources:     resourceRequest,
		Security: domain.SecurityContract{
			Isolation:        domain.IsolationClass(security.Isolation),
			VerifySignature:  security.VerifySignature,
			SignaturePath:    security.SignaturePath,
			Privileged:       security.Privileged,
			AllowedProviders: append([]string(nil), security.AllowedProviders...),
		},
		Args:        append([]string(nil), a.Args...),
		WorkingDir:  a.WorkingDir,
		Environment: cloneMap(a.Environment), SecretRefs: cloneMap(a.SecretRefs),
		Digest: a.Digest,
	}
	if len(m.Volumes) > 0 {
		spec.Volumes = make([]domain.VolumeClaim, 0, len(m.Volumes))
		for _, volume := range m.Volumes {
			spec.Volumes = append(spec.Volumes, domain.VolumeClaim{Name: volume.Name, MountPath: volume.MountPath})
		}
	}
	if security.Memory != nil {
		spec.Security.MemoryProvider = security.Memory.Provider
		spec.Security.MemoryProfile = security.Memory.Profile
		spec.Security.MemoryRequired = security.Memory.Required
	}
	if m.Network != nil {
		n := m.Network
		spec.Network = domain.NetworkRequirement{
			Provider: n.Provider,
			Network:  n.Network,
			Required: n.Required,
			Public:   n.Public,
		}
		spec.Security.NetworkProvider = n.Provider
		spec.Security.NetworkRequired = n.Required
		spec.Network.Bonds = make([]domain.Bond, 0, len(n.Bonds))
		for _, bond := range n.Bonds {
			spec.Network.Bonds = append(spec.Network.Bonds, domain.Bond{
				Source:      bond.Source,
				Destination: bond.Destination,
				Protocol:    strings.ToLower(bond.Protocol),
				Ports:       append([]uint16(nil), bond.Ports...),
			})
		}
	}
	if m.Placement != nil {
		spec.Placement = domain.PlacementConstraints{
			Architectures:        append([]string(nil), m.Placement.Architectures...),
			NodeSelector:         cloneMap(m.Placement.NodeSelector),
			SpreadFailureDomains: m.Placement.SpreadFailureDomains,
		}
	}
	if m.Health != nil {
		kind := m.Health.Kind
		if kind == "" {
			kind = "process"
		}
		interval, err := time.ParseDuration(m.Health.Interval)
		if err != nil {
			return Result{}, fmt.Errorf("health.interval: %w", err)
		}
		timeout, err := time.ParseDuration(m.Health.Timeout)
		if err != nil {
			return Result{}, fmt.Errorf("health.timeout: %w", err)
		}
		spec.Health = domain.HealthCheck{Kind: kind, Target: m.Health.Target, Interval: interval, Timeout: timeout, FailureThreshold: m.Health.FailureThreshold}
	}
	if m.Restart != nil {
		spec.Restart = domain.RestartPolicy{
			Mode:          m.Restart.Mode,
			MaxRetries:    m.Restart.MaxRetries,
			BackoffMillis: m.Restart.BackoffMillis,
		}
	}
	if m.Deployment != nil {
		spec.Deployment = domain.DeploymentPolicy{
			Strategy:          m.Deployment.Strategy,
			MaxUnavailable:    m.Deployment.MaxUnavailable,
			RollbackOnFailure: m.Deployment.RollbackOnFailure,
		}
	}

	admitted, err := admission.Validate(spec, capabilities)
	if err != nil {
		return Result{}, fmt.Errorf("manifest admission: %w", err)
	}
	degraded := make([]string, 0, len(admitted.Conditions))
	for _, condition := range admitted.Conditions {
		if condition.Type == "Degraded" || condition.Status != "True" {
			degraded = append(degraded, condition.Message)
		}
	}
	return Result{
		Spec:             admitted.Spec,
		Degraded:         degraded,
		ReadinessBlocked: admitted.ReadinessBlocked,
	}, nil
}
func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
